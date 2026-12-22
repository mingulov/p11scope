//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/tick.rs

use super::*;

impl Engine {
    /// SelectionLowering (§1.8): manifest selection tables over a
    /// graph-owned scratch clone of the cursor plan. Admissions are
    /// discarded — the cursor plan already carries the admitted state,
    /// so none are installed at Q — and refusals become skips with the
    /// legacy subject. Outcomes match the twin exactly: they depend
    /// only on policy, present modules, object match and key sets, all
    /// equal across twins; the scratch mutations are dropped. One table
    /// per credit: `add_selection_table` scans the slot keys.
    pub(in crate::discovery::engine) fn step_facts_lowering(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if !graph.facts.measured {
            let mut tables = 0usize;
            let mut overflow = false;
            for manifest in self.inputs.manifests() {
                match tables.checked_add(manifest.selection_evidence.tables.len()) {
                    Some(total) => tables = total,
                    None => overflow = true,
                }
            }
            let per = std::mem::size_of::<Skipped>()
                .checked_add(FACTS_REFUSAL_REASON_BOUND)
                .and_then(|per| per.checked_add(OWNED_ALLOCATION_PADDING));
            let bound = per
                .and_then(|per| tables.checked_mul(per))
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING));
            if overflow || bound.is_none() {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            let Some(lease) = self.facts_reserve(graph, reserve, bound) else {
                return Self::graph_idle(true);
            };
            // Live: refusal skips move into the counters at Install.
            graph.facts.live_storage.push(lease);
            graph.facts.skips.reserve(tables);
            graph.facts.measured = true;
        }
        if self.inputs.manifests().is_empty() {
            graph.facts.advance(FactsStep::ObjectSkips);
            return Self::graph_idle(true);
        }
        if graph.facts.scratch.is_none() {
            let ready = graph.plan.plan().is_some() && graph.plan.required_bytes().is_some();
            if !ready {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            let required = graph.plan.required_bytes();
            let Some(lease) = self.facts_reserve(graph, reserve, required) else {
                return Self::graph_idle(true);
            };
            let clone = graph.plan.plan().cloned();
            let Some(clone) = clone else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.facts.scratch_storage = Some(lease);
            graph.facts.scratch = Some(clone);
        }
        if graph.pins.loaned_output().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        // One table per credit; manifests without a provider or module
        // are skipped exactly like `lower_manifest_selection_tables`.
        loop {
            let at = (graph.facts.scratch_manifest, graph.facts.scratch_table);
            if at.0 >= self.inputs.manifests().len() {
                graph.facts.advance(FactsStep::ObjectSkips);
                return Self::graph_idle(true);
            }
            let manifest = &self.inputs.manifests()[at.0];
            let g = &mut *graph;
            let (pins, facts) = (&g.pins, &mut g.facts);
            let loaned = pins.loaned_output().expect("loaned pins checked above");
            let scratch = facts.scratch.as_mut().expect("scratch cloned above");
            let Some(provider) = manifest_module_object(manifest, loaned) else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            let Some(module) = scratch
                .modules
                .iter()
                .find(|module| module.object == provider)
                .map(|module| module.id)
            else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            let mut targets = manifest_selection_targets(manifest, loaned).skip(at.1);
            let Some((_, targets)) = targets.next() else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            facts.scratch_table += 1;
            if let Err(reason) = scratch.add_selection_table(self.publish.plan(), module, targets) {
                facts.skips.push_back(Skipped {
                    subject: "offline interface selection".into(),
                    reason,
                });
            }
            return Self::graph_idle(true);
        }
    }

    /// ObjectSkips (§1.8): the `record_object_skips` append delta over
    /// the cursor plan, in twin order. The retain half is vacuous at Q:
    /// the cursor plan carries only fresh-broad skips (manifest orphans,
    /// never scan gaps), and removal cannot newly attach a gap. The delta
    /// also seeds the counters and plan dedup sets Install steps 7-8 use.
    pub(in crate::discovery::engine) fn step_facts_object_skips(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            // Strided measure over old counters, cursor skips and graph
            // skips. The plan delta takes old plus graph skips live; the
            // cursor skips only seed the private dedup sets.
            let old_len = self.publish.scan_counters().object_skips.len();
            let cursor_len = graph
                .plan
                .plan()
                .map(|plan| plan.skipped.len())
                .unwrap_or(0);
            let skips_len = graph.facts.skips.len();
            let total = old_len.saturating_add(cursor_len).saturating_add(skips_len);
            let from = graph.facts.index;
            let until = total.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for position in from..until {
                let skip = if position < old_len {
                    &self.publish.scan_counters().object_skips[position]
                } else if position - old_len < cursor_len {
                    &graph.plan.plan().expect("cursor checked above").skipped[position - old_len]
                } else {
                    &graph.facts.skips[position - old_len - cursor_len]
                };
                match facts_skip_bound(skip.subject.len(), skip.reason.len())
                    .and_then(|bound| bytes.checked_add(bound))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < total {
                return Self::graph_idle(true);
            }
            let private = old_len
                .checked_add(cursor_len)
                .and_then(|n| n.checked_add(skips_len))
                .and_then(|n| n.checked_mul(FACTS_TREE_ENTRY_OVERHEAD * 2 + 1));
            // Live: the plan-delta skip entries plus their deque buffer;
            // the deque may allocate up to twice the reserved capacity.
            let live = old_len
                .checked_add(skips_len)
                .and_then(|n| n.checked_mul(std::mem::size_of::<Skipped>() * 2))
                .and_then(|buffer| bytes.checked_add(buffer));
            let Some(live_lease) = self.facts_reserve(graph, reserve, live) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph
                .facts
                .plan_skipped
                .reserve(old_len.saturating_add(graph.facts.skips.len()));
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            let cursor_len = graph
                .plan
                .plan()
                .map(|plan| plan.skipped.len())
                .unwrap_or(0);
            let from = graph.facts.index;
            let until = cursor_len.min(from.saturating_add(GRAPH_STRIDE));
            for position in from..until {
                let skip =
                    graph.plan.plan().expect("cursor checked above").skipped[position].clone();
                graph
                    .facts
                    .plan_dedup
                    .insert((skip.subject.clone(), skip.reason.clone()));
            }
            graph.facts.index = until;
            if until >= cursor_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            let old_len = self.publish.scan_counters().object_skips.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            for position in from..until {
                let skip = self.publish.scan_counters().object_skips[position].clone();
                let pair = (skip.subject.clone(), skip.reason.clone());
                graph.facts.dedup.insert(pair.clone());
                if graph.facts.plan_dedup.insert(pair) {
                    graph.facts.plan_skipped.push_back(skip);
                }
            }
            graph.facts.index = until;
            if until >= old_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let skips_len = graph.facts.skips.len();
        let from = graph.facts.index;
        let until = skips_len.min(from.saturating_add(GRAPH_STRIDE));
        for position in from..until {
            let skip = graph.facts.skips[position].clone();
            let pair = (skip.subject.clone(), skip.reason.clone());
            if graph.facts.plan_dedup.insert(pair) {
                graph.facts.plan_skipped.push_back(skip);
            }
        }
        graph.facts.index = until;
        if until >= skips_len {
            graph.facts.advance(FactsStep::Corroboration);
        }
        Self::graph_idle(true)
    }

    /// Corroboration (§1.8): retain the entries whose objects all survive
    /// in the cursor plan modules with loaned summaries; the rest name
    /// invalidated old-plan modules. Mirrors the retain row exactly.
    pub(in crate::discovery::engine) fn step_facts_corroboration(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.pins.loaned_output().is_none() || graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let old_len = self.publish.scan_counters().corroboration.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for entry in &self.publish.scan_counters().corroboration[from..until] {
                match facts_corroboration_entry_bound(entry.0.len())
                    .and_then(|per| bytes.checked_add(per))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < old_len {
                return Self::graph_idle(true);
            }
            let private = self
                .publish
                .plan()
                .modules
                .len()
                .checked_add(
                    graph
                        .plan
                        .plan()
                        .map(|plan| plan.modules.len())
                        .unwrap_or(0),
                )
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<PinnedObjectId>()
                            .checked_add(std::mem::size_of::<(usize, u8)>())?
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
                    )
                });
            // Live: the retained corroboration entries; private: the
            // old-plan object index. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.corroboration.reserve(old_len);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Old-plan object index for invalidation lookups.
            let modules_len = self.publish.plan().modules.len();
            let from = graph.facts.index;
            let until = modules_len.min(from.saturating_add(GRAPH_STRIDE));
            for (position, module) in self.publish.plan().modules[from..until].iter().enumerate() {
                graph
                    .facts
                    .module_by_object
                    .entry(module.object)
                    .and_modify(|slot| slot.1 = slot.1.saturating_add(1).min(2))
                    .or_insert((from + position, 1));
            }
            graph.facts.index = until;
            if until >= modules_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            // Cursor-plan module objects, sliced directly: the twin's
            // rebuilt set with no whole-plan Vec per credit.
            let modules_len = graph
                .plan
                .plan()
                .map(|plan| plan.modules.len())
                .unwrap_or(0);
            let from = graph.facts.index;
            let until = modules_len.min(from.saturating_add(GRAPH_STRIDE));
            let cursor = graph.plan.plan().expect("cursor checked above");
            for module in &cursor.modules[from..until] {
                graph.facts.module_objects.insert(module.object);
            }
            graph.facts.index = until;
            if until >= modules_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let old_len = self.publish.scan_counters().corroboration.len();
        let from = graph.facts.index;
        let mut units = 0usize;
        let mut position = from;
        while position < old_len && units < GRAPH_STRIDE {
            let (objects, _) = &self.publish.scan_counters().corroboration[position];
            units = units.saturating_add(1).saturating_add(objects.len());
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            let keep = !objects.is_empty()
                && objects.iter().all(|object| {
                    graph.facts.module_objects.contains(object) && loaned.summary(*object).is_some()
                });
            if keep {
                let entry = self.publish.scan_counters().corroboration[position].clone();
                graph.facts.corroboration.push(entry);
            } else {
                let mut invalidated = Vec::new();
                for object in objects {
                    if let Some((index, _)) = graph.facts.module_by_object.get(object) {
                        invalidated.push(self.publish.plan().modules[*index].id);
                    }
                }
                for module in invalidated {
                    graph.facts.invalidated_modules.insert(module);
                }
            }
            position += 1;
        }
        graph.facts.index = position;
        if position >= old_len {
            graph.facts.advance(FactsStep::Fallbacks);
        }
        Self::graph_idle(true)
    }

    /// Fallbacks (§1.8): retain the fallbacks whose replacement keeps a
    /// loaned summary with its proof in the cursor plan; the rest name
    /// invalidated manifest objects. Unit-counted: one entry minimum per
    /// credit so a large proof still makes progress.
    pub(in crate::discovery::engine) fn step_facts_fallbacks(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.pins.loaned_output().is_none() || graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let old_len = self.publish.scan_counters().manifest_fallbacks.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for fallback in &self.publish.scan_counters().manifest_fallbacks[from..until] {
                match facts_fallback_entry_bound(
                    fallback.proof.tables.len(),
                    fallback.proof.required_targets.len(),
                )
                .and_then(|per| bytes.checked_add(per))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < old_len {
                return Self::graph_idle(true);
            }
            let per = std::mem::size_of::<plan::AttachKey>()
                .checked_add(std::mem::size_of::<usize>())
                .and_then(|per| per.checked_add(FACTS_TREE_ENTRY_OVERHEAD));
            let private = per.and_then(|per| {
                graph
                    .plan
                    .plan()
                    .map(|plan| plan.slots.len())
                    .unwrap_or(0)
                    .checked_mul(per)
            });
            // Live: the retained fallback entries; private: the
            // cursor-plan slot index. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.fallbacks.reserve(old_len);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Cursor-plan slot index for proof target lookups, sliced
            // directly off the cursor plan: no whole-plan Vec per credit.
            let slots_len = graph.plan.plan().map(|plan| plan.slots.len()).unwrap_or(0);
            let from = graph.facts.index;
            let until = slots_len.min(from.saturating_add(GRAPH_STRIDE));
            let cursor = graph.plan.plan().expect("cursor checked above");
            for (offset, slot) in cursor.slots[from..until].iter().enumerate() {
                graph.facts.slot_index.insert(
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    from + offset,
                );
            }
            graph.facts.index = until;
            if until >= slots_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let old_len = self.publish.scan_counters().manifest_fallbacks.len();
        let from = graph.facts.index;
        let mut units = 0usize;
        let mut position = from;
        while position < old_len && (units < GRAPH_STRIDE || position == from) {
            let fallback = &self.publish.scan_counters().manifest_fallbacks[position];
            units = units
                .saturating_add(1)
                .saturating_add(fallback.proof.tables.len())
                .saturating_add(fallback.proof.required_targets.len().saturating_mul(2));
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            let cursor = graph.plan.plan().expect("cursor checked above");
            let keep = loaned.summary(fallback.replacement).is_some()
                && Self::facts_proof_in_plan(
                    &fallback.proof,
                    &self.publish.plan().modules,
                    cursor,
                    &graph.facts.module_by_object,
                    &graph.facts.slot_index,
                );
            if keep {
                let entry = self.publish.scan_counters().manifest_fallbacks[position].clone();
                graph.facts.fallbacks.push(entry);
            } else {
                graph
                    .facts
                    .invalidated_fallbacks
                    .insert((fallback.manifest, fallback.object));
            }
            position += 1;
        }
        graph.facts.index = position;
        if position >= old_len {
            graph.facts.advance(FactsStep::Claims);
        }
        Self::graph_idle(true)
    }
}
