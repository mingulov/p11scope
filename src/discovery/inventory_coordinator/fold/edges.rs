//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/fold.rs

use super::*;

owned_state! {
    /// Work counts of the fold's edge and instance passes.
    #[cfg(test)]
    pub(crate) struct FoldEdgeVisits {
        /// Caller edges touched while folding (test count): every
        /// per-edge pass of the commit counts, so the admitted preflight
        /// (one unit per edge) holds only when each edge folds once.
        fold_edge_commit_visits: u64,
        /// Caller instances touched while folding (test count): every
        /// per-instance pass of the commit counts, so the admitted
        /// preflight (one unit per instance) holds only when each folds
        /// once.
        fold_instance_commit_visits: u64,
        /// Departed identities inserted by caller folds (test count).
        fold_commit_identity_inserts: u64,
        /// (Edge folds, instance folds) completed when each departed
        /// identity inserted, in insertion order (test timeline): the
        /// inserts ride inside the charged member traversal, so each
        /// mark precedes the traversal's end.
        fold_identity_insert_marks: Vec<(u64, u64)>,
        /// Edges examined while sizing fold admission (test count): the
        /// stop-paced member pre-index, never a per-caller range scan.
        fold_edge_sizing_visits: std::cell::Cell<u64>,
        /// Count-ownership summaries examined while sizing fold admission
        /// (test count): the stop-paced member pre-index.
        fold_summary_sizing_visits: std::cell::Cell<u64>,
    }
}

#[cfg(test)]
impl FoldEdgeVisits {
    pub(crate) fn new() -> Self {
        Self {
            fold_edge_commit_visits: 0,
            fold_instance_commit_visits: 0,
            fold_commit_identity_inserts: 0,
            fold_identity_insert_marks: Vec::new(),
            fold_edge_sizing_visits: std::cell::Cell::new(0),
            fold_summary_sizing_visits: std::cell::Cell::new(0),
        }
    }
}

/// Per-caller member keys for fold admission and commit, indexed once
/// per retire call through the shared stride: edge and count-ownership
/// summary keys by owning caller. Admission costs read the lengths
/// instead of scanning ranges, and the atomic commit takes its keys
/// from here, so every member folds exactly once and sizing never
/// runs past a stop.
pub(in crate::discovery::engine::inventory_coordinator) struct MemberSizes {
    pub(in crate::discovery::engine::inventory_coordinator) edges:
        HashMap<CallerId, Vec<(CallerId, ModuleId)>>,
    pub(in crate::discovery::engine::inventory_coordinator) summaries:
        HashMap<CallerId, Vec<(CallerId, u32)>>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// One caller edge's fold facts through the same reads the live
    /// presentation uses — coverage, entry observation, semantic label
    /// and layer flag — so the fold judges identical facts. A missing
    /// edge has no facts.
    #[allow(clippy::too_many_arguments)]
    fn caller_edge_fold_facts(
        &self,
        caller: CallerId,
        module: ModuleId,
        forwarding: &BTreeSet<ModuleId>,
        claimed_children: &BTreeSet<(CallerId, ModuleId)>,
        active_set: &BTreeSet<CallerId>,
        refused_set: &BTreeSet<CallerId>,
    ) -> Option<EdgeFoldFacts> {
        let edge = self.registry.edge(caller, module)?;
        let coverage = self.presented_coverage(edge);
        let observation = self.registry.entry_observation_for(edge, &coverage);
        let semantic_label = crate::inventory_present::edge_semantic_label(
            edge.semantics.as_ref(),
            claimed_children.contains(&(caller, module)),
        );
        let forwarding = crate::inventory_present::edge_layer_is_forwarding(
            module,
            caller,
            forwarding,
            active_set,
            refused_set,
        );
        Some(EdgeFoldFacts {
            coverage,
            observation,
            semantic_label,
            forwarding,
        })
    }

    /// Fold one caller edge into its module's departed aggregate,
    /// through the same facts the live presentation reads. Returns the
    /// folded entries and whether the edge carried claims; a missing
    /// edge (already folded) contributes nothing.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fold_caller_edge_for_fold(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        forwarding: &BTreeSet<ModuleId>,
        claimed_children: &BTreeSet<(CallerId, ModuleId)>,
        active_set: &BTreeSet<CallerId>,
        refused_set: &BTreeSet<CallerId>,
        now_ns: u64,
    ) -> Option<(u64, bool)> {
        #[cfg(test)]
        {
            self.fold_edges.fold_edge_commit_visits =
                self.fold_edges.fold_edge_commit_visits.saturating_add(1);
        }
        let facts = self.caller_edge_fold_facts(
            caller,
            module,
            forwarding,
            claimed_children,
            active_set,
            refused_set,
        )?;
        let stats = self
            .registry
            .fold_caller_edge(caller, module, facts, now_ns);
        Some((stats.entries, stats.had_claims))
    }

    /// Fold one instance into its module's departed aggregate. Returns
    /// its module, whether it joined (any API returns), and whether it
    /// carried claims; a missing instance contributes nothing.
    pub(super) fn fold_caller_instance_for_fold(
        &mut self,
        instance: RegistryInstanceId,
        now_ns: u64,
    ) -> Option<(ModuleId, bool, bool)> {
        #[cfg(test)]
        {
            self.fold_edges.fold_instance_commit_visits = self
                .fold_edges
                .fold_instance_commit_visits
                .saturating_add(1);
        }
        let taken = self.registry.take_instance_for_fold(instance)?;
        let (module, joined, claims) =
            crate::discovery::caller_registry::CallerRegistry::taken_instance_marks(
                taken.record.module,
                taken.semantic.as_ref(),
            );
        // Key rows outlive their instance row: keep the join keys
        // so text and CBOM still resolve provider and program.
        self.registry
            .insert_folded_instance(taken.record.module, instance, taken.record.caller);
        self.registry.fold_taken_instance(taken, now_ns);
        Some((module, joined, claims))
    }

    /// Name one folded caller in one touched module's departed
    /// identity set, on the member traversal's first touch of that
    /// module; a row-less caller (no edges, no instances) counts on
    /// without naming anything, exactly like before. The reservation
    /// charges one unit per insert, derived from the same per-pass
    /// index the traversal folds from, so the admitted cost covers
    /// both without a separate module pass.
    pub(super) fn insert_folded_module_identity(
        &mut self,
        id: CallerId,
        record: &crate::discovery::caller_registry::CallerRecord,
        module: ModuleId,
        status: Option<crate::caller_metadata::presentation::MetadataStatus>,
    ) {
        #[cfg(test)]
        {
            self.fold_edges.fold_commit_identity_inserts = self
                .fold_edges
                .fold_commit_identity_inserts
                .saturating_add(1);
            self.fold_edges.fold_identity_insert_marks.push((
                self.fold_edges.fold_edge_commit_visits,
                self.fold_edges.fold_instance_commit_visits,
            ));
        }
        self.registry.insert_departed_identity(
            module,
            DepartedIdentity {
                caller: id,
                pid: record.pid,
                start_time: record.start_time,
                incarnation: record.incarnation,
                exe: record.exe.clone(),
                authority: record.authority,
                lifecycle: record.lifecycle,
                lifecycle_reason: record.lifecycle_reason.clone(),
                first_seen_ns: record.first_seen_ns,
                last_seen_ns: record.last_seen_ns,
                exec_observed: record.exec_observed,
                metadata_status: status,
            },
        );
    }

    /// Test-only: edges examined while sizing fold admission.
    #[cfg(test)]
    pub(crate) fn fold_edge_sizing_visits_for_test(&self) -> u64 {
        self.fold_edges.fold_edge_sizing_visits.get()
    }

    /// Test-only: count-ownership summaries examined while sizing fold
    /// admission.
    #[cfg(test)]
    pub(crate) fn fold_summary_sizing_visits_for_test(&self) -> u64 {
        self.fold_edges.fold_summary_sizing_visits.get()
    }

    /// Test-only: caller edges touched while folding.
    #[cfg(test)]
    pub(crate) fn fold_edge_commit_visits_for_test(&self) -> u64 {
        self.fold_edges.fold_edge_commit_visits
    }

    /// Test-only: caller instances touched while folding.
    #[cfg(test)]
    pub(crate) fn fold_instance_commit_visits_for_test(&self) -> u64 {
        self.fold_edges.fold_instance_commit_visits
    }

    /// Test-only: departed identities inserted by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_commit_identity_inserts_for_test(&self) -> u64 {
        self.fold_edges.fold_commit_identity_inserts
    }

    /// Test-only: (edge folds, instance folds) completed at each
    /// departed-identity insert, in insertion order.
    #[cfg(test)]
    pub(crate) fn fold_identity_insert_marks_for_test(&self) -> &[(u64, u64)] {
        &self.fold_edges.fold_identity_insert_marks
    }

    /// Index per-caller edge and count-ownership summary keys, one
    /// scan of each table per retire call: admission costs read the
    /// lengths and the commits fold from the keys instead of scanning
    /// per-caller ranges. Counts every examined row through `unit` and
    /// aborts (`None`) when it asks; the index is pure, so the caller
    /// requeues and rebuilds.
    pub(super) fn fold_member_sizes(&self, mut unit: impl FnMut() -> bool) -> Option<MemberSizes> {
        let mut edges: HashMap<CallerId, Vec<(CallerId, ModuleId)>> = HashMap::new();
        for edge in self.registry.edges() {
            #[cfg(test)]
            {
                self.fold_edges.fold_edge_sizing_visits.set(
                    self.fold_edges
                        .fold_edge_sizing_visits
                        .get()
                        .saturating_add(1),
                );
            }
            if unit() {
                return None;
            }
            edges
                .entry(edge.caller)
                .or_default()
                .push((edge.caller, edge.module));
        }
        let mut summaries: HashMap<CallerId, Vec<(CallerId, u32)>> = HashMap::new();
        for key in self.pairs.ownership().summary_keys() {
            #[cfg(test)]
            {
                self.fold_edges.fold_summary_sizing_visits.set(
                    self.fold_edges
                        .fold_summary_sizing_visits
                        .get()
                        .saturating_add(1),
                );
            }
            if unit() {
                return None;
            }
            summaries.entry(key.0).or_default().push(*key);
        }
        Some(MemberSizes { edges, summaries })
    }
}
