//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    /// Census at immutable publication, never on the semantic ingress path.
    /// The byte pool and these counts cover both legacy and instance reducers.
    pub(crate) fn semantic_resource_occupancy(&self) -> crate::semantics_edge::S1Occupancy {
        let mut total = crate::semantics_edge::S1Occupancy::default();
        #[cfg(test)]
        self.note_registry_visits(self.records.edge_count());
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
        for reducer in self
            .records
            .edges()
            .filter_map(|edge| edge.semantics.as_ref())
            .chain(
                self.instance_state
                    .semantics
                    .values()
                    .filter_map(|edge| edge.semantics.as_ref()),
            )
        {
            let usage = reducer.resource_usage();
            total.open_bindings += usage.open_bindings;
            total.active_machines += usage.active_machines;
            total.pending_calls += usage.pending_calls;
            total.detached_calls += usage.detached_calls;
            total.mechanisms += usage.mechanisms;
            total.operation_categories += usage.operation_categories;
            total.provenance_functions += usage.provenance_functions;
            total.provenance_function_bytes += usage.provenance_function_bytes;
            total.provenance_function_capacity_bytes += usage.provenance_function_capacity_bytes;
            total.provenance_returns += usage.provenance_returns;
            total.async_function_bytes += usage.async_function_bytes;
            total.async_function_capacity_bytes += usage.async_function_capacity_bytes;
            total.origin_vectors += usage.origin_vectors;
            total.origin_elements += usage.origin_elements;
            total.origin_capacity_elements += usage.origin_capacity_elements;
        }
        total
    }

    pub(crate) fn instances(&self) -> impl Iterator<Item = &InstanceRecord> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.records.len());
        self.instance_state.records.values()
    }

    /// Unmetered full-scan minima for the coverage differential:
    /// pole-for-pole the pre-dirty-queue reconcile scan, without
    /// tripping the visit meter the twins assert on.
    #[cfg(test)]
    pub(crate) fn reference_observe_minima_for_test(
        &self,
    ) -> std::collections::BTreeMap<(CallerId, ModuleId), u64> {
        let mut full = std::collections::BTreeMap::<(CallerId, ModuleId), u64>::new();
        for instance in self.instance_state.records.values() {
            full.entry((instance.caller, instance.module))
                .and_modify(|first| *first = (*first).min(instance.first_seen_ns))
                .or_insert(instance.first_seen_ns);
        }
        full
    }

    /// Keymeta Task 7 instance attribution (spec §17.5): the proved
    /// instance id for one (caller, module) pair — `Some` exactly
    /// when one live instance for the pair exists. One map probe,
    /// never a registry scan; duplicates and absences attach
    /// nothing, never synthesized.
    pub(crate) fn instance_pair_unique(
        &self,
        caller: CallerId,
        module: ModuleId,
    ) -> Option<RegistryInstanceId> {
        match self.instance_state.pairs.get(&(caller, module)) {
            Some(members) if members.len() == 1 => members.first().copied(),
            _ => None,
        }
    }

    /// B17 leg-2 inventory projection: every registered instance for one
    /// ledger identity's `(domain, image)` as `(router id, instance,
    /// module)` rows. Records are append-only, so the match is exact for
    /// the snapshot; the projection groups rows by their recorded module.
    pub(crate) fn reload_disclosure_instances(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Vec<(u64, RegistryInstanceId, ModuleId)> {
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.records.len());
        self.instance_state
            .records
            .values()
            .filter(|record| record.key.domain == domain && record.key.image == image)
            .map(|record| (record.key.router.get(), record.id, record.module))
            .collect()
    }
    pub(crate) fn instance_semantic_edges(&self) -> impl Iterator<Item = &InstanceSemanticRecord> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
        self.instance_state.semantics.values()
    }
    pub(crate) fn instance_limit(&self) -> usize {
        self.instance_state.limit
    }
    pub(crate) fn instance_refused(&self) -> u64 {
        self.instance_state.refused
    }
    /// Mark one refused instance registration: the caller keeps no
    /// instance from it, so the terminal counts must not call the
    /// caller a timing miss.
    pub(crate) fn note_registration_refused(&mut self, caller: CallerId) {
        self.instance_state
            .registration_refused_callers
            .insert(caller);
    }
    /// Whether any instance registration for this caller refused.
    pub(crate) fn registration_refused(&self, caller: CallerId) -> bool {
        self.instance_state
            .registration_refused_callers
            .contains(&caller)
    }

    /// Take one caller's refused-registration mark for the departed
    /// fold, reporting whether it was set. The fold carries the mark
    /// into the terminal refused-admission count, so the terminal
    /// stays exact without one mark per folded caller.
    pub(crate) fn take_registration_refused(&mut self, caller: CallerId) -> bool {
        self.instance_state
            .registration_refused_callers
            .remove(&caller)
    }
    pub(crate) fn instance_semantic_occupied(&self) -> usize {
        self.instance_state.occupied
    }
    pub(crate) fn instance_semantic_refused(&self) -> u64 {
        self.instance_state.semantic_refused
    }
    pub(crate) fn instance_negative_limit(&self) -> usize {
        self.instance_state.negative_limit
    }
    pub(crate) fn instance_negative_occupied(&self) -> usize {
        self.instance_state.negatives.len()
    }
    pub(crate) fn instance_negative_refused(&self) -> u64 {
        self.instance_state.negative_refused
    }
    pub(crate) fn instance_negative_exhausted(&self) -> bool {
        self.instance_state.negative_exhausted
    }
    pub(crate) fn instance_semantic_unknown_edges(&self) -> usize {
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        let live = self
            .instance_state
            .semantics
            .values()
            .filter(|s| {
                s.semantics
                    .as_ref()
                    .is_none_or(|r| r.label() != crate::semantics_edge::SEMANTIC_OBSERVED)
            })
            .count();
        self.records
            .modules()
            .filter_map(|module| module.departed_use.as_ref())
            .map(|departed| departed.instance_semantic_unknown_edges as usize)
            .fold(live, usize::saturating_add)
    }

    pub(crate) fn note_instance(&mut self, input: AdmittedInstance) {
        self.intake.stage(Mutation::NoteInstance(input));
    }

    pub(crate) fn begin_joint_registrations(&self) -> JointRegistrationStart {
        JointRegistrationStart(self.intake.staged().len())
    }

    pub(crate) fn end_joint_registrations(
        &self,
        start: JointRegistrationStart,
    ) -> JointRegistrationWindow {
        assert!(start.0 <= self.intake.staged().len());
        JointRegistrationWindow {
            start: start.0,
            end: self.intake.staged().len(),
        }
    }

    pub(super) fn joint_staged_key(&self, at: usize) -> &InstanceKey {
        match &self.intake.staged()[at] {
            Mutation::NoteInstance(input) => &input.key,
            Mutation::ObserveInstanceSemantic(input) => &input.key,
            Mutation::InstanceSemanticLoss(_)
            | Mutation::RetireInstance(_)
            | Mutation::NoteMapping { .. }
            | Mutation::ObserveEntries { .. }
            | Mutation::SetInFlight { .. }
            | Mutation::ObserveSemantic { .. }
            | Mutation::NoteSemanticLoss { .. }
            | Mutation::NoteRefreshLoss { .. }
            | Mutation::NoteCountedLoss
            | Mutation::NoteCountedPidExit
            | Mutation::NoteCountedUntil { .. }
            | Mutation::NoteMappedBeforeProbes { .. }
            | Mutation::NoteNotMappedAt { .. }
            | Mutation::NoteWitness { .. }
            | Mutation::NoteBoundWitness { .. }
            | Mutation::NoteUnboundWitness { .. }
            | Mutation::NoteLaterUnidentifiedCalls { .. }
            | Mutation::NoteUnresolvedWitness
            | Mutation::NoteUseBeforeAdmission { .. }
            | Mutation::NoteWitnessCensus { .. }
            | Mutation::NoteCoverage { .. }
            | Mutation::NoteCountedUse { .. }
            | Mutation::NotePendingCount { .. }
            | Mutation::NotePairsUncounted { .. }
            | Mutation::NoteHealthRegression { .. }
            | Mutation::EndWatches { .. }
            | Mutation::RetireCaller { .. }
            | Mutation::NoteModuleAbsent { .. }
            | Mutation::NoteMemberUnscanned { .. }
            | Mutation::RecordGap { .. }
            | Mutation::RecordNote { .. }
            | Mutation::ClassifyGap { .. }
            | Mutation::RecordKeyedGap { .. }
            | Mutation::RecordAggregatedUnrouted { .. }
            | Mutation::RecordAggregatedExhaustion { .. }
            | Mutation::DiscloseSettledAggregates
            | Mutation::RecordAggregatedShed { .. } => {
                unreachable!("only original registration/call rows enter this index")
            }
        }
    }

    /// Whether a staged registration row could mint at the drain:
    /// identified module, proven image, live caller with an edge,
    /// in-domain boundary, and no blocking negative. Mirrors the
    /// drain's refusal checks in [`Self::apply_instance`] against
    /// the state the drain will have applied by the row's turn:
    /// a `NoteMapping` staged BEFORE the row creates its module
    /// and edge at the drain, so it counts here too — in the
    /// first quantum the genuine caller's module and edge exist
    /// only as such a staged mapping, and reading drained state
    /// alone sorts the genuine row with the unbound churn.
    /// Ordering-only, never authority (the drain re-checks
    /// everything at apply time, and the fits count is unchanged
    /// — misclassification only costs a row its priority, never
    /// correctness). Keys already held need no mirror: the fits
    /// loop skips by_key hits itself.
    pub(super) fn staged_row_could_mint(&self, at: usize) -> bool {
        let Mutation::NoteInstance(input) = &self.intake.staged()[at] else {
            return false;
        };
        if matches!(input.key.module, ModuleKey::Unidentified { .. })
            || input.key.image.task_cookie == 0
        {
            return false;
        }
        if self.retired.contains(input.caller) {
            return false;
        }
        let module = self.records.module_id(&input.key.module);
        // Mappings staged before this row apply before it at the
        // drain: any caller creates the module, this caller
        // creates the edge. Scans the staged prefix only when the
        // drained state lacks the piece; allocates nothing.
        let staged_mapping = |caller: Option<CallerId>| {
            #[cfg(test)]
            self.note_registry_visits(at);
            self.intake.staged()[..at].iter().any(|mutation| {
                matches!(mutation, Mutation::NoteMapping { admitted, info, .. }
                    if info.key == input.key.module
                        && caller.is_none_or(|caller| admitted.caller() == caller))
            })
        };
        if module.is_none() && !staged_mapping(None) {
            return false;
        }
        let live_edge =
            module.is_some_and(|module| self.records.edge(input.caller, module).is_some());
        if !live_edge && !staged_mapping(Some(input.caller)) {
            return false;
        }
        if input.boundary.is_some_and(|p| p.domain != input.key.domain) {
            return false;
        }
        // Retained negatives split by what they name: Domain,
        // Task and Image match without the module id, so they
        // block a staged-only row exactly as at the drain; only
        // Module and Exact name a drained module id, which a
        // module the drain has not created yet cannot have (ids
        // are never reused).
        for negative in self.negatives_matching(
            input.key.domain,
            input.key.image.task_cookie,
            input.key.image.exec_id,
            Some(input.key.router.get()),
            module,
        ) {
            if negative.authority_exhausted || negative.retirement.is_some() {
                return false;
            }
        }
        true
    }
}
