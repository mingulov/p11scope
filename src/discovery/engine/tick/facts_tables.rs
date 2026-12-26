//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/tick.rs

use super::*;

impl Engine {
    /// Claims (§1.8): retain the claims over live views with live
    /// bindings, replicating the retain predicate condition by
    /// condition (`declined` is empty and `pending_selection` is `None`
    /// on the conservative path), then prune table conflicts exactly
    /// like the twin. Prune conflicts have no graph refuse row (their
    /// refuse touches history and coverage, outside Install 6-8); the
    /// fixture raises none and G11 guards the history equality.
    pub(in crate::discovery::engine) fn step_facts_claims(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.pins.loaned_output().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let after = graph.facts.claims_cursor.clone();
            let range: Vec<(SelectionClaimKey, usize)> = match after {
                None => self
                    .selection
                    .claims()
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.object_path.len()))
                    .collect(),
                Some(after) => self
                    .selection
                    .claims()
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.object_path.len()))
                    .collect(),
            };
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for (_, path_len) in &range {
                match facts_claim_entry_bound(*path_len).and_then(|per| bytes.checked_add(per)) {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.measure_bytes = bytes;
            if let Some((last, _)) = range.last() {
                graph.facts.claims_cursor = Some(last.clone());
            }
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            let private = self
                .view_table
                .views()
                .len()
                .checked_add(self.publish.plan().slots.len())
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<plan::AttachKey>()
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
                    )
                });
            // Live: the retained claims; private: the live-view and
            // active-key sets. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            graph.facts.claims_cursor = None;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Live views, read once instead of per claim per view.
            let views_len = self.view_table.views().len();
            let from = graph.facts.index;
            let until = views_len.min(from.saturating_add(GRAPH_STRIDE));
            for view in &self.view_table.views()[from..until] {
                if !matches!(view.life(), Life::Ended(_)) {
                    graph.facts.live_views.insert(view.id());
                }
            }
            graph.facts.index = until;
            if until >= views_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            // Active old-plan slot keys: the twin reads the old plan.
            let slots_len = self.publish.plan().slots.len();
            let from = graph.facts.index;
            let until = slots_len.min(from.saturating_add(GRAPH_STRIDE));
            for slot in &self.publish.plan().slots[from..until] {
                if self.publish.plan().is_active(slot.index) {
                    graph.facts.active_keys.insert(plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    });
                }
            }
            graph.facts.index = until;
            if until >= slots_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 3 {
            let after = graph.facts.claims_cursor.clone();
            let range: Vec<(SelectionClaimKey, SelectionClaim)> = match after {
                None => self
                    .selection
                    .claims()
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.clone()))
                    .collect(),
                Some(after) => self
                    .selection
                    .claims()
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.clone()))
                    .collect(),
            };
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            for (key, claim) in &range {
                let Some(binding) = self.selection.bindings().get(&key.binding_id) else {
                    continue;
                };
                let live_view = graph.facts.live_views.contains(&key.view);
                let binding_live = binding.attached
                    && !binding.retired
                    && binding.context.get() == key.context
                    && binding.view == key.view
                    && binding.object == key.hook_owner
                    && self.export_context_owns_view(binding.context, key.view)
                    && loaned
                        .owned_timing_key(binding.object)
                        .is_some_and(|provider| provider == key.provider)
                    && loaned.summary(claim.target.object).is_some()
                    && claim.target.object == key.selected_object
                    && claim.target.file_offset == key.file_offset;
                if live_view && binding_live && graph.facts.active_keys.contains(&claim.target) {
                    graph.facts.claims.insert(key.clone(), claim.clone());
                }
            }
            if let Some((last, _)) = range.last() {
                graph.facts.claims_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 4;
            return Self::graph_idle(true);
        }
        // Whole prune, like the twin: conflicts are absent below.
        let _conflicts = prune_selection_table_conflicts(&mut graph.facts.claims);
        graph.facts.advance(FactsStep::Tables);
        Self::graph_idle(true)
    }

    /// Tables (§1.8): retain the tables whose view lives with a provider
    /// module in the rebound set, then admit the active claim tables
    /// over the lowering scratch. Latch mismatches, missing modules and
    /// admission failures drop their claims; admission failures also
    /// queue skips with the legacy subject. The refuse half of those
    /// paths touches history and coverage, outside Install 6-8; the
    /// fixture raises none and G11 guards the history equality. One
    /// active table per credit: admission scans the slot keys.
    pub(in crate::discovery::engine) fn step_facts_tables(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.pins.loaned_output().is_none() || graph.rebind.modules().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let after = graph.facts.tables_cursor.clone();
            let range: Vec<(SelectionTableKey, usize)> = match after {
                None => self
                    .selection
                    .tables()
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| {
                        let strings: usize = fact
                            .targets
                            .iter()
                            .map(|target| target.object_path.len())
                            .sum();
                        (key.clone(), strings)
                    })
                    .collect(),
                Some(after) => self
                    .selection
                    .tables()
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| {
                        let strings: usize = fact
                            .targets
                            .iter()
                            .map(|target| target.object_path.len())
                            .sum();
                        (key.clone(), strings)
                    })
                    .collect(),
            };
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for (_, strings) in &range {
                match facts_table_entry_bound(*strings).and_then(|per| bytes.checked_add(per)) {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.measure_bytes = bytes;
            if let Some((last, _)) = range.last() {
                graph.facts.tables_cursor = Some(last.clone());
            }
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            let provider = graph
                .rebind
                .modules()
                .map(|modules| modules.len())
                .unwrap_or(0)
                .checked_add(graph.facts.claims.len())
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<(ProcessViewId, PinnedTimingKey)>()
                            .checked_add(std::mem::size_of::<PinnedObjectId>())?
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?
                            .checked_add(FACTS_TIMING_KEY_STRINGS)?,
                    )
                });
            // Live: the retained tables plus the admission-skip deque
            // buffer (skips move into the counters at Install; their
            // unbounded reason strings ride pool slack, as before).
            // Private: the provider index plus the dropped-claim buffer.
            // Both buffers may allocate up to twice the reservation.
            let live = graph
                .facts
                .claims
                .len()
                .checked_mul(std::mem::size_of::<Skipped>() * 2)
                .and_then(|buffer| bytes.checked_add(buffer));
            let private = graph
                .facts
                .claims
                .len()
                .checked_mul(std::mem::size_of::<SelectionClaimKey>() * 2)
                .and_then(|buffer| provider.and_then(|index| index.checked_add(buffer)));
            let Some(live_lease) = self.facts_reserve(graph, reserve, live) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.table_skips.reserve(graph.facts.claims.len());
            graph.facts.drop_claims.reserve(graph.facts.claims.len());
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            graph.facts.tables_cursor = None;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Rebound provider objects by (view, timing key). Providers
            // are unique per object, so first-match order is irrelevant.
            let modules = graph.rebind.modules().expect("rebind checked above");
            let from = graph.facts.index;
            let until = modules.len().min(from.saturating_add(GRAPH_STRIDE));
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            for module in &modules[from..until] {
                if let Some(provider) = loaned.owned_timing_key(module.object) {
                    graph
                        .facts
                        .module_provider_objects
                        .entry((module.scanned.view, provider))
                        .or_insert(module.object);
                }
            }
            graph.facts.index = until;
            if until >= modules.len() {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            let after = graph.facts.tables_cursor.clone();
            let range: Vec<(SelectionTableKey, SelectionTableFact)> = match after {
                None => self
                    .selection
                    .tables()
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| (key.clone(), fact.clone()))
                    .collect(),
                Some(after) => self
                    .selection
                    .tables()
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| (key.clone(), fact.clone()))
                    .collect(),
            };
            for (key, fact) in &range {
                let live = graph.facts.live_views.contains(&key.view)
                    && graph
                        .facts
                        .module_provider_objects
                        .contains_key(&(key.view, key.provider.clone()));
                if live {
                    graph.facts.tables.insert(key.clone(), fact.clone());
                }
            }
            if let Some((last, _)) = range.last() {
                graph.facts.tables_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 3;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 3 {
            // Whole actives build, like the twin; the loop strides below.
            let active = selection_tables_from_claims(&graph.facts.claims);
            graph.facts.active_tables = active;
            graph.facts.substep = 4;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 4 {
            let Some((key, table)) = graph.facts.active_tables.pop_first() else {
                graph.facts.substep = 5;
                graph.facts.index = 0;
                return Self::graph_idle(true);
            };
            if graph.facts.tables.get(&key).is_some_and(|known| {
                known.object != table.object
                    || known.file_offset != table.file_offset
                    || !same_selection_target_set(&known.targets, &table.targets)
            }) {
                graph.facts.drop_tables.insert(key);
                return Self::graph_idle(true);
            }
            graph
                .facts
                .tables
                .entry(key.clone())
                .or_insert_with(|| table.clone());
            let object = graph
                .facts
                .module_provider_objects
                .get(&(key.view, key.provider.clone()))
                .copied();
            let module = object.and_then(|object| {
                graph
                    .facts
                    .module_by_object
                    .get(&object)
                    .and_then(|(index, count)| (*count == 1).then_some(*index))
            });
            let Some(module) = module else {
                graph.facts.drop_tables.insert(key);
                return Self::graph_idle(true);
            };
            if !self.facts_ensure_scratch(graph, reserve) {
                // The popped table is requeued so the refusal path and a
                // later retry keep it. Refusal already recorded above.
                graph.facts.active_tables.insert(key, table);
                return Self::graph_idle(true);
            }
            let module_id = self.publish.plan().modules[module].id;
            let g = &mut *graph;
            let facts = &mut g.facts;
            let scratch = facts.scratch.as_mut().expect("scratch ensured above");
            if let Err(reason) =
                scratch.add_selection_table(self.publish.plan(), module_id, table.targets.clone())
            {
                facts.table_skips.push_back(Skipped {
                    subject: "live interface selection".into(),
                    reason,
                });
                facts.drop_tables.insert(key);
            }
            Self::graph_idle(true)
        } else if graph.facts.substep == 5 {
            // Collect the claims whose table key was dropped.
            let after = graph.facts.drop_cursor.clone();
            let range: Vec<SelectionClaimKey> = match after {
                None => graph
                    .facts
                    .claims
                    .keys()
                    .take(GRAPH_STRIDE)
                    .cloned()
                    .collect(),
                Some(after) => graph
                    .facts
                    .claims
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, _)| key.clone())
                    .collect(),
            };
            for key in &range {
                if graph.facts.drop_tables.contains(&selection_table_key(key)) {
                    graph.facts.drop_claims.push(key.clone());
                }
            }
            if let Some(last) = range.last() {
                graph.facts.drop_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 6;
            graph.facts.index = 0;
            Self::graph_idle(true)
        } else if graph.facts.substep == 6 {
            let from = graph.facts.index;
            let until = graph
                .facts
                .drop_claims
                .len()
                .min(from.saturating_add(GRAPH_STRIDE));
            let victims: Vec<SelectionClaimKey> = graph.facts.drop_claims[from..until].to_vec();
            for key in &victims {
                graph.facts.claims.remove(key);
            }
            graph.facts.index = until;
            if until >= graph.facts.drop_claims.len() {
                graph.facts.substep = 7;
            }
            Self::graph_idle(true)
        } else {
            // The scratch plan has no strided drain: its maps are private
            // to plan.rs. Dropping it whole matches the twin's rebuilt
            // drop; a plan.rs drain is the followup for strict striding.
            graph.facts.scratch = None;
            graph.facts.scratch_storage = None;
            graph.facts.advance(FactsStep::Done);
            Self::graph_idle(true)
        }
    }
}
