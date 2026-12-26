//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs
//!
//! The registry's rows: which callers it retains, which modules, and which
//! caller maps which module. Every row is admitted against its budget here,
//! and every refusal is counted here.

use super::*;

owned_state! {
    /// Retained callers, modules and the edges between them, with the
    /// admissions refused for lack of room.
    pub(crate) struct RegistryRecords {
        limits: RegistryLimits,
        next_module: u32,
        callers: BTreeSet<CallerId>,
        modules: BTreeMap<ModuleId, ModuleRecord>,
        modules_by_key: BTreeMap<ModuleKey, ModuleId>,
        edges: BTreeMap<(CallerId, ModuleId), EdgeRecord>,
        /// Attach endpoints of the admitted modules.
        endpoints_total: usize,
        callers_refused: u64,
        modules_refused: u64,
        edges_refused: u64,
        endpoints_refused: u64,
    }
}

/// The endpoints one verdict charges: only an admitted module has any.
fn endpoint_cost(state: AdmissionState, endpoints: Option<usize>) -> usize {
    match state {
        AdmissionState::Admitted => endpoints.unwrap_or(0),
        AdmissionState::Refused | AdmissionState::Unresolved => 0,
    }
}

impl RegistryRecords {
    pub(super) fn new(limits: RegistryLimits) -> Self {
        Self {
            limits,
            next_module: 0,
            callers: BTreeSet::new(),
            modules: BTreeMap::new(),
            modules_by_key: BTreeMap::new(),
            edges: BTreeMap::new(),
            endpoints_total: 0,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
        }
    }

    /// The enforced budgets.
    pub(super) fn limits(&self) -> RegistryLimits {
        self.limits
    }

    pub(super) fn holds_caller(&self, caller: CallerId) -> bool {
        self.callers.contains(&caller)
    }

    /// Retain a caller, or count its refusal at the budget.
    pub(super) fn admit_caller(&mut self, caller: CallerId) -> Result<(), BudgetRefusal> {
        if self.callers.contains(&caller) {
            return Ok(());
        }
        if self.callers.len() >= self.limits.max_callers {
            self.callers_refused = self.callers_refused.saturating_add(1);
            return Err(BudgetRefusal {
                resource: "callers",
                limit: self.limits.max_callers,
                requested: self.callers.len() + 1,
            });
        }
        self.callers.insert(caller);
        Ok(())
    }

    /// The caller has no rows left to show.
    pub(super) fn drop_caller(&mut self, caller: CallerId) {
        self.callers.remove(&caller);
    }

    pub(super) fn caller_count(&self) -> usize {
        self.callers.len()
    }

    pub(super) fn module_id(&self, key: &ModuleKey) -> Option<ModuleId> {
        self.modules_by_key.get(key).copied()
    }

    pub(super) fn module(&self, id: ModuleId) -> Option<&ModuleRecord> {
        self.modules.get(&id)
    }

    pub(super) fn module_mut(&mut self, id: ModuleId) -> Option<&mut ModuleRecord> {
        self.modules.get_mut(&id)
    }

    pub(super) fn modules(
        &self,
    ) -> std::collections::btree_map::Values<'_, ModuleId, ModuleRecord> {
        self.modules.values()
    }

    pub(super) fn modules_mut(&mut self) -> impl Iterator<Item = &mut ModuleRecord> {
        self.modules.values_mut()
    }

    pub(super) fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// Rows of the key index, for the memory line.
    pub(super) fn module_key_count(&self) -> usize {
        self.modules_by_key.len()
    }

    /// Retain a module first seen through `info`, or count its refusal at
    /// the module or the endpoint budget. Retained modules and their edges
    /// are untouched by a refusal.
    pub(super) fn admit_module(&mut self, info: &ModuleInfo) -> Result<ModuleId, BudgetRefusal> {
        if self.modules.len() >= self.limits.max_modules {
            self.modules_refused = self.modules_refused.saturating_add(1);
            return Err(BudgetRefusal {
                resource: "modules",
                limit: self.limits.max_modules,
                requested: self.modules.len() + 1,
            });
        }
        let requested = self
            .endpoints_total
            .saturating_add(endpoint_cost(info.admission, info.admission_endpoints));
        if requested > self.limits.max_endpoints {
            self.endpoints_refused = self.endpoints_refused.saturating_add(1);
            return Err(BudgetRefusal {
                resource: "endpoints",
                limit: self.limits.max_endpoints,
                requested,
            });
        }
        self.endpoints_total = requested;
        Ok(self.insert_module(info))
    }

    fn insert_module(&mut self, info: &ModuleInfo) -> ModuleId {
        let id = ModuleId(self.next_module);
        self.next_module = self.next_module.saturating_add(1);
        self.modules.insert(
            id,
            ModuleRecord {
                id,
                key: info.key.clone(),
                paths: BTreeSet::from([info.path.clone()]),
                build_id: info.build_id.clone(),
                identity_source: info.identity_source.clone(),
                admission: info.admission,
                admission_class: info.admission_class.clone(),
                admission_endpoints: info.admission_endpoints,
                admission_reasons: info.admission_reasons.clone(),
                admission_history: Vec::new(),
                lifecycle: ModuleLifecycle::Mapped,
                unloaded_observed: false,
                unbound_use: None,
                departed_use: None,
            },
        );
        self.modules_by_key.insert(info.key.clone(), id);
        id
    }

    /// Give a retained module the attach set's new verdict. The module is
    /// retained already: the endpoint total follows, and never refuses.
    pub(super) fn follow_verdict(&mut self, id: ModuleId, info: &ModuleInfo) {
        let Some(record) = self.modules.get_mut(&id) else {
            return;
        };
        let old = endpoint_cost(record.admission, record.admission_endpoints);
        record.admission = info.admission;
        record.admission_class = info.admission_class.clone();
        record.admission_endpoints = info.admission_endpoints;
        record.admission_reasons = info.admission_reasons.clone();
        self.endpoints_total = self
            .endpoints_total
            .saturating_sub(old)
            .saturating_add(endpoint_cost(info.admission, info.admission_endpoints));
    }

    pub(super) fn edge(&self, caller: CallerId, module: ModuleId) -> Option<&EdgeRecord> {
        self.edges.get(&(caller, module))
    }

    pub(super) fn edge_mut(
        &mut self,
        caller: CallerId,
        module: ModuleId,
    ) -> Option<&mut EdgeRecord> {
        self.edges.get_mut(&(caller, module))
    }

    pub(super) fn edges(
        &self,
    ) -> std::collections::btree_map::Values<'_, (CallerId, ModuleId), EdgeRecord> {
        self.edges.values()
    }

    pub(super) fn edges_mut(&mut self) -> impl Iterator<Item = &mut EdgeRecord> {
        self.edges.values_mut()
    }

    pub(super) fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// One caller's edges, without walking any other caller's.
    pub(super) fn edges_of(&self, caller: CallerId) -> impl Iterator<Item = &EdgeRecord> {
        self.edges
            .range((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
            .map(|(_, edge)| edge)
    }

    /// As [`Self::edges_of`], for changing them.
    pub(super) fn edges_of_mut(
        &mut self,
        caller: CallerId,
    ) -> impl Iterator<Item = &mut EdgeRecord> {
        self.edges
            .range_mut((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
            .map(|(_, edge)| edge)
    }

    /// Retain a caller's first mapping of a module, or count its refusal
    /// at the budget.
    pub(super) fn admit_edge(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        evidence: MappingEvidence,
        at_ns: u64,
    ) -> Result<(), BudgetRefusal> {
        if self.edges.len() >= self.limits.max_edges {
            self.edges_refused = self.edges_refused.saturating_add(1);
            return Err(BudgetRefusal {
                resource: "edges",
                limit: self.limits.max_edges,
                requested: self.edges.len() + 1,
            });
        }
        self.insert_edge(caller, module, evidence, at_ns);
        Ok(())
    }

    fn insert_edge(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        evidence: MappingEvidence,
        at_ns: u64,
    ) {
        self.edges.insert(
            (caller, module),
            EdgeRecord {
                caller,
                module,
                mapping: MappingState::Mapped,
                mapping_reason: None,
                mapping_evidence: evidence,
                mapping_first_seen_ns: at_ns,
                mapping_last_seen_ns: at_ns,
                mapping_interruptions: 0,
                probes_at_sight_ns: None,
                seen_before_new_watch: false,
                entry_count: 0,
                counters: Vec::new(),
                entry_saturated: false,
                called_first_ns: None,
                entry_first_seen_ns: None,
                entry_last_seen_ns: None,
                entry_in_flight: false,
                entry_rose_pass: 0,
                semantics: None,
                double_loaded: false,
                coverage: EdgeCoverage::default(),
            },
        );
    }

    /// The edge folds into its module's departed use and stops being a row.
    pub(super) fn take_edge(&mut self, caller: CallerId, module: ModuleId) -> Option<EdgeRecord> {
        self.edges.remove(&(caller, module))
    }

    pub(super) fn endpoints_total(&self) -> usize {
        self.endpoints_total
    }

    pub(super) fn callers_refused(&self) -> u64 {
        self.callers_refused
    }

    pub(super) fn modules_refused(&self) -> u64 {
        self.modules_refused
    }

    pub(super) fn edges_refused(&self) -> u64 {
        self.edges_refused
    }

    pub(super) fn endpoints_refused(&self) -> u64 {
        self.endpoints_refused
    }

    /// Bind one module key to one caller as a mapped admission would leave
    /// it, past every budget: feed-selection tests prove no admission.
    #[cfg(test)]
    pub(super) fn scripted_edge(&mut self, info: &ModuleInfo, caller: CallerId) -> ModuleId {
        let module = match self.module_id(&info.key) {
            Some(id) => id,
            None => self.insert_module(info),
        };
        self.insert_edge(caller, module, MappingEvidence::DeepScan, 0);
        module
    }
}
