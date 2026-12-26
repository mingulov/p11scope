//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// Semantic totals of folded callers, across the run.
    pub(crate) struct FoldedGlobals {
        /// Distinct folded mechanism rows across all per-module departed
        /// aggregates: the run-wide [`MAX_FOLDED_MECHANISMS_GLOBAL`]
        /// budget. Monotonic: folds never leave the aggregate.
        folded_mechs_global: usize,
        /// Folded caller identities across all per-module departed sets:
        /// the run-wide identity budget (mirroring
        /// [`DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL`]). Monotonic.
        folded_identities_global: usize,
        /// Folded instance join keys across all per-module departed sets:
        /// the run-wide [`MAX_FOLDED_INSTANCES_GLOBAL`] budget. Monotonic.
        folded_instances_global: usize,
    }
}

impl FoldedGlobals {
    pub(crate) fn new() -> Self {
        Self {
            folded_mechs_global: 0,
            folded_identities_global: 0,
            folded_instances_global: 0,
        }
    }
}

impl CallerRegistry {
    /// Derived summary only: true when at least one edge holds usage
    /// coverage (counted, witnessed, or watched). Never an input to any
    /// edge's coverage.
    pub(crate) fn usage_feed(&self) -> bool {
        #[cfg(test)]
        self.note_registry_visits(self.records.edge_count());
        self.records
            .edges()
            .any(|edge| !matches!(self.coverage(edge), UseCoverage::Unknown(_)))
    }

    pub(crate) fn modules(&self) -> impl Iterator<Item = &ModuleRecord> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        self.records.modules()
    }

    pub(crate) fn module(&self, id: ModuleId) -> Option<&ModuleRecord> {
        self.records.module(id)
    }

    #[allow(dead_code)] // Key lookup for the privileged entry feed; unit tests pin it.
    pub(crate) fn module_id_for(&self, key: &ModuleKey) -> Option<ModuleId> {
        self.records.module_id(key)
    }

    pub(crate) fn edges(&self) -> impl Iterator<Item = &EdgeRecord> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_registry_visits(self.records.edge_count());
        self.records.edges()
    }

    pub(crate) fn edge(&self, caller: CallerId, module: ModuleId) -> Option<&EdgeRecord> {
        self.records.edge(caller, module)
    }

    /// Whether `caller` still backs a rendered registry fact: an edge,
    /// an instance or an instance-semantic row. Gaps name folded
    /// callers by label (their evidence never pins a row), so a
    /// gap alone never keeps a caller set entry. A retired caller
    /// with none of these holds no per-caller registry state beyond
    /// its retirement refusal entry.
    pub(crate) fn caller_has_rendered_state(&self, caller: CallerId) -> bool {
        self.records.edges_of(caller).next().is_some()
            || self.instances().any(|row| row.caller == caller)
            || self
                .instance_semantic_edges()
                .any(|row| row.caller == caller)
    }

    /// Drop a retired caller from the registry's caller set once it has
    /// no rendered rows left. Its `retired` refusal entry stays: late
    /// mapping evidence for the incarnation must still be refused, not
    /// admitted under a dead caller ID.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn compact_retired_caller(&mut self, caller: CallerId) {
        if self.retired.contains(caller) && !self.caller_has_rendered_state(caller) {
            self.records.drop_caller(caller);
            self.capture_start.forget(caller);
        }
    }

    /// Drop a departed-folded caller from the registry's caller set.
    /// The fold removes every edge, instance and instance-semantic row
    /// of the caller (instance records and semantics are created and
    /// removed only as pairs), so no per-candidate scan is needed: the
    /// retire loop calls this once per forgotten caller instead of
    /// scanning both instance tables per candidate (item 9). The
    /// `retired` refusal entry stays. Debug builds assert the
    /// no-rows-remain invariant on every folded caller.
    pub(crate) fn compact_folded_caller(&mut self, caller: CallerId) {
        debug_assert!(
            !self.caller_has_rendered_state(caller),
            "a folded caller keeps no rendered rows"
        );
        if self.retired.contains(caller) {
            self.records.drop_caller(caller);
            self.capture_start.forget(caller);
        }
    }

    /// Fold one departed caller's edge into its module's
    /// [`DepartedUse`] and remove the row, releasing its semantic
    /// occupancy and resource charges. Every count, distribution and
    /// breakdown folds exactly (saturating); the caller-side facts
    /// arrive derived. Missing rows fold nothing and count nothing.
    pub(crate) fn fold_caller_edge(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        facts: EdgeFoldFacts,
        now_ns: u64,
    ) -> EdgeFoldStats {
        let Some(edge) = self.records.take_edge(caller, module) else {
            return EdgeFoldStats {
                entries: 0,
                had_claims: false,
            };
        };
        let counted_until_ns = self.counted_until_ns(&edge);
        self.note_edge_mapping_remove(module, edge.mapping);
        let had_claims = edge
            .semantics
            .as_ref()
            .is_some_and(EdgeSemantics::has_claims);
        if edge.semantics.is_some() {
            self.semantic_budget.release();
        }
        let stats = EdgeFoldStats {
            entries: edge.entry_count,
            had_claims,
        };
        let module_record = self
            .records
            .module_mut(module)
            .expect("folded edge module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.callers == 0 && departed.edges == 0 && departed.instances_folded == 0 {
            departed.first_ns = now_ns;
        }
        departed.edges = departed.edges.saturating_add(1);
        departed.entries = departed.entries.saturating_add(edge.entry_count);
        if edge.entry_saturated {
            departed.entries_saturated = departed.entries_saturated.saturating_add(1);
        }
        if edge.entry_count > 0 || edge.entry_in_flight {
            departed.entries_observed = departed.entries_observed.saturating_add(1);
        }
        min_opt(&mut departed.entries_first_min_ns, edge.entry_first_seen_ns);
        max_opt(&mut departed.entries_last_max_ns, edge.entry_last_seen_ns);
        if edge.entry_in_flight {
            departed.entries_in_flight = departed.entries_in_flight.saturating_add(1);
        }
        bump_count(&mut departed.entry_observation, facts.observation.label());
        match facts.earlier_calls {
            Some(EarlierCalls::Missing { before_ns }) => {
                departed.coverage_early = departed.coverage_early.saturating_add(1);
                max_opt(
                    &mut departed.coverage_uncounted_before_max_ns,
                    Some(before_ns),
                );
            }
            Some(EarlierCalls::MayBeMissing { before_ns }) => {
                departed.coverage_maybe_early = departed.coverage_maybe_early.saturating_add(1);
                max_opt(
                    &mut departed.coverage_maybe_uncounted_before_max_ns,
                    Some(before_ns),
                );
            }
            None => {}
        }
        match &facts.coverage {
            UseCoverage::Counted {
                since_ns,
                lossy,
                pid_exit,
            } => {
                departed.coverage_counted = departed.coverage_counted.saturating_add(1);
                if *lossy {
                    departed.coverage_lossy = departed.coverage_lossy.saturating_add(1);
                }
                if *pid_exit {
                    departed.coverage_pid_exit = departed.coverage_pid_exit.saturating_add(1);
                }
                min_opt(&mut departed.coverage_since_min_ns, Some(*since_ns));
                min_opt(&mut departed.coverage_until_min_ns, counted_until_ns);
                max_opt(&mut departed.coverage_until_max_ns, counted_until_ns);
            }
            UseCoverage::Witnessed { first_ns } => {
                departed.coverage_witnessed = departed.coverage_witnessed.saturating_add(1);
                min_opt(&mut departed.coverage_first_min_ns, Some(*first_ns));
            }
            UseCoverage::WatchedNoUse { since_ns, until_ns } => {
                departed.coverage_watched_no_use =
                    departed.coverage_watched_no_use.saturating_add(1);
                min_opt(&mut departed.coverage_since_min_ns, Some(*since_ns));
                min_opt(&mut departed.coverage_until_min_ns, *until_ns);
                max_opt(&mut departed.coverage_until_max_ns, *until_ns);
            }
            UseCoverage::Unknown(reason) => {
                bump_count(&mut departed.coverage_unknown, reason.code());
            }
        }
        match edge.mapping {
            MappingState::Mapped => {
                departed.mapping_mapped = departed.mapping_mapped.saturating_add(1);
            }
            MappingState::Ended => {
                departed.mapping_ended = departed.mapping_ended.saturating_add(1);
            }
            MappingState::Uncertain => {
                departed.mapping_uncertain = departed.mapping_uncertain.saturating_add(1);
            }
        }
        match edge.mapping_evidence {
            MappingEvidence::DeepScan => {
                departed.mapping_deep_scan = departed.mapping_deep_scan.saturating_add(1);
            }
            MappingEvidence::MapsMatch => {
                departed.mapping_maps_match = departed.mapping_maps_match.saturating_add(1);
            }
        }
        departed.mapping_interruptions = departed
            .mapping_interruptions
            .saturating_add(edge.mapping_interruptions);
        min_opt(
            &mut departed.mapping_first_min_ns,
            Some(edge.mapping_first_seen_ns),
        );
        max_opt(
            &mut departed.mapping_last_max_ns,
            Some(edge.mapping_last_seen_ns),
        );
        if let Some(reason) = edge.mapping_reason {
            if let Some(count) = departed.mapping_reasons.get_mut(&reason) {
                *count = count.saturating_add(1);
            } else if departed.mapping_reasons.len() < MAX_EDGE_PROVENANCE_RETURNS {
                departed.mapping_reasons.insert(reason, 1);
            } else {
                departed.mapping_reasons_overflow =
                    departed.mapping_reasons_overflow.saturating_add(1);
            }
        }
        bump_count(&mut departed.semantic_labels, facts.semantic_label);
        if facts.semantic_label != SEMANTIC_OBSERVED {
            departed.semantic_unknown_edges = departed.semantic_unknown_edges.saturating_add(1);
        }
        if let Some(semantics) = edge.semantics {
            Self::fold_reducer(departed, &mut self.folded.folded_mechs_global, semantics);
        }
        stats
    }

    /// Fold one owned semantic reducer into the aggregate: live
    /// machines, pending calls, detached async ids and open sessions
    /// end here through the retirement path (machines explicitly
    /// unknown, the rest counted), then every counter, mechanism row
    /// and evidence field folds. Dropping the reducer refunds its
    /// resource charges to the shared pool. Edges and instances share
    /// this path: both own an [`EdgeSemantics`].
    pub(super) fn fold_reducer(
        departed: &mut DepartedUse,
        mechs_global: &mut usize,
        mut semantics: EdgeSemantics,
    ) {
        let summary = semantics.active_summary();
        let lens = semantics.memory_lens();
        semantics.invalidate();
        let ops = &mut departed.operations;
        let settled: u64 = summary.iter().map(|(_, _, count)| *count).sum();
        ops.settled_machines = ops.settled_machines.saturating_add(settled);
        ops.settled_pending = ops.settled_pending.saturating_add(lens.pending.len);
        ops.settled_detached = ops.settled_detached.saturating_add(lens.detached.len);
        ops.settled_open = ops.settled_open.saturating_add(lens.open.len);
        for (category, state, count) in summary {
            let key = (category, state.label());
            if let Some(held) = ops.settled_active.get_mut(&key) {
                *held = held.saturating_add(count);
            } else if ops.settled_active.len() < MAX_EDGE_PROVENANCE_FUNCTIONS {
                ops.settled_active.insert(key, count);
            } else {
                ops.settled_active_overflow = ops.settled_active_overflow.saturating_add(count);
            }
        }
        departed.has_claims = departed.has_claims || semantics.has_claims();
        ops.calls = ops.calls.saturating_add(semantics.calls());
        ops.started = ops.started.saturating_add(semantics.started());
        ops.completed = ops.completed.saturating_add(semantics.completed());
        ops.cancelled = ops.cancelled.saturating_add(semantics.cancelled());
        ops.failed = ops.failed.saturating_add(semantics.failed());
        ops.unknown = ops.unknown.saturating_add(semantics.unknown());
        ops.orphans = ops.orphans.saturating_add(semantics.orphans());
        ops.dropped = ops.dropped.saturating_add(semantics.dropped());
        ops.last_seen_ns = ops.last_seen_ns.max(semantics.last_seen_ns());
        let evidence = semantics.evidence();
        ops.evidence.state_reconciliations = ops
            .evidence
            .state_reconciliations
            .saturating_add(evidence.state_reconciliations);
        ops.evidence.session_cancel_ambiguities = ops
            .evidence
            .session_cancel_ambiguities
            .saturating_add(evidence.session_cancel_ambiguities);
        ops.evidence.session_cancel_unknown_flags = ops
            .evidence
            .session_cancel_unknown_flags
            .saturating_add(evidence.session_cancel_unknown_flags);
        ops.evidence.operation_state_imports = ops
            .evidence
            .operation_state_imports
            .saturating_add(evidence.operation_state_imports);
        ops.evidence.auth_state_ambiguities = ops
            .evidence
            .auth_state_ambiguities
            .saturating_add(evidence.auth_state_ambiguities);
        ops.evidence.semantic_capture_failures = ops
            .evidence
            .semantic_capture_failures
            .saturating_add(evidence.semantic_capture_failures);
        ops.evidence.async_duplicates = ops
            .evidence
            .async_duplicates
            .saturating_add(evidence.async_duplicates);
        ops.evidence.async_evictions = ops
            .evidence
            .async_evictions
            .saturating_add(evidence.async_evictions);
        ops.evidence.unmatched_closes = ops
            .evidence
            .unmatched_closes
            .saturating_add(evidence.unmatched_closes);
        for (id, stat) in semantics.mechanisms() {
            if let Some(row) = departed.mechs.get_mut(id) {
                row.calls = row.calls.saturating_add(stat.calls);
                row.errors = row.errors.saturating_add(stat.errors);
                row.ops.extend(stat.ops.iter().copied());
                row.last_seen_ns = row.last_seen_ns.max(stat.last_seen_ns);
                for function in &stat.functions {
                    if !row.functions.contains(function) {
                        if row.functions.len() >= MAX_EDGE_PROVENANCE_FUNCTIONS {
                            row.truncated = true;
                            break;
                        }
                        row.functions.insert(function.clone());
                    }
                }
                for rv in &stat.returns {
                    if !row.returns.contains(rv) {
                        if row.returns.len() >= MAX_EDGE_PROVENANCE_RETURNS {
                            row.truncated = true;
                            break;
                        }
                        row.returns.insert(*rv);
                    }
                }
                row.truncated = row.truncated || stat.truncated;
                continue;
            }
            if departed.mechs.len() >= MAX_EDGE_MECHANISMS
                || *mechs_global >= MAX_FOLDED_MECHANISMS_GLOBAL
            {
                departed.mechs_overflow = departed.mechs_overflow.saturating_add(1);
                departed.mechs_overflow_calls =
                    departed.mechs_overflow_calls.saturating_add(stat.calls);
                departed.mechs_overflow_errors =
                    departed.mechs_overflow_errors.saturating_add(stat.errors);
                continue;
            }
            let mut row = FoldedMech {
                calls: stat.calls,
                errors: stat.errors,
                ops: stat.ops.clone(),
                last_seen_ns: stat.last_seen_ns,
                functions: stat.functions.clone(),
                returns: stat.returns.clone(),
                truncated: stat.truncated,
            };
            while row.functions.len() > MAX_EDGE_PROVENANCE_FUNCTIONS {
                row.functions.pop_last();
                row.truncated = true;
            }
            while row.returns.len() > MAX_EDGE_PROVENANCE_RETURNS {
                row.returns.pop_last();
                row.truncated = true;
            }
            departed.mechs.insert(*id, row);
            *mechs_global = mechs_global.saturating_add(1);
        }
    }

    /// Fold one taken instance (see
    /// [`instance_input::TakenInstance`]) into its module's aggregate:
    /// the row's state and reason, its API returns, its live semantic
    /// label into the per-label distribution, and its S1 rows
    /// through the shared reducer fold.
    pub(crate) fn fold_taken_instance(
        &mut self,
        taken: instance_input::TakenInstance,
        now_ns: u64,
    ) {
        let module = taken.record.module;
        let module_record = self
            .records
            .module_mut(module)
            .expect("folded instance module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.callers == 0 && departed.edges == 0 && departed.instances_folded == 0 {
            departed.first_ns = now_ns;
        }
        departed.instances_folded = departed.instances_folded.saturating_add(1);
        match taken.record.state {
            instance_input::InstanceLifecycle::Observed => {
                departed.instances_observed = departed.instances_observed.saturating_add(1);
            }
            instance_input::InstanceLifecycle::Uncertain => {
                departed.instances_uncertain = departed.instances_uncertain.saturating_add(1);
            }
            instance_input::InstanceLifecycle::Retired => {
                departed.instances_retired = departed.instances_retired.saturating_add(1);
            }
        }
        if taken.settled_live {
            departed.instances_settled_live = departed.instances_settled_live.saturating_add(1);
        }
        match taken.record.reason {
            Some(reason) => bump_count(&mut departed.instance_reasons, reason.label()),
            None => {
                departed.instance_null_reasons = departed.instance_null_reasons.saturating_add(1);
            }
        }
        min_opt(
            &mut departed.instance_first_min_ns,
            Some(taken.record.first_seen_ns),
        );
        max_opt(
            &mut departed.instance_last_max_ns,
            Some(taken.record.last_seen_ns),
        );
        let Some(semantic) = taken.semantic else {
            return;
        };
        departed.instance_api_returns = departed
            .instance_api_returns
            .saturating_add(semantic.api_returns.unwrap_or(0));
        if semantic.saturated {
            departed.instance_api_returns_saturated_rows = departed
                .instance_api_returns_saturated_rows
                .saturating_add(1);
        }
        departed.instance_historical_only_returns = departed
            .instance_historical_only_returns
            .saturating_add(semantic.historical_only_returns);
        if semantic.lossy {
            departed.instance_lossy_rows = departed.instance_lossy_rows.saturating_add(1);
        }
        for reason in &semantic.reasons {
            bump_count(&mut departed.instance_loss_reasons, reason.label());
        }
        // Labels and mechanisms fold from the same source: the
        // instance's live label joins the per-label distribution
        // beside the edge's own label, so a withheld edge with
        // observed children folds observed. Without this the
        // aggregate records withheld labels with observed mechanisms
        // from different sources. The unknown census reads the same
        // folded label, so the two can never drift (the label already
        // covers the double-load and unattributable latches).
        let label = instance_semantic_label(semantic.semantics.as_ref(), semantic.api_returns);
        bump_count(&mut departed.semantic_labels, label);
        if label != SEMANTIC_OBSERVED {
            departed.instance_semantic_unknown_edges =
                departed.instance_semantic_unknown_edges.saturating_add(1);
        }
        if let Some(reducer) = semantic.semantics {
            Self::fold_reducer(departed, &mut self.folded.folded_mechs_global, reducer);
        }
    }

    pub(crate) fn departed_totals(&self) -> DepartedTotals {
        let mut totals = DepartedTotals {
            edges: 0,
            entries: 0,
            mech_overflow: 0,
            identities_dropped: 0,
            instances_folded: 0,
            has_claims: false,
        };
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        for departed in self
            .records
            .modules()
            .filter_map(|module| module.departed_use.as_ref())
        {
            totals.edges = totals.edges.saturating_add(departed.edges);
            totals.entries = totals.entries.saturating_add(departed.entries);
            totals.mech_overflow = totals.mech_overflow.saturating_add(departed.mechs_overflow);
            totals.identities_dropped = totals
                .identities_dropped
                .saturating_add(departed.identities_dropped);
            totals.instances_folded = totals
                .instances_folded
                .saturating_add(departed.instances_folded);
            totals.has_claims = totals.has_claims || departed.has_claims;
        }
        totals
    }

    /// Name one folded caller in its module's bounded identity set,
    /// mirroring [`Self::insert_unbound_image`]: a known caller keeps
    /// its first row, a new caller past the per-module or run-wide
    /// bound saturates and counts as dropped instead of growing.
    pub(crate) fn insert_departed_identity(
        &mut self,
        module: ModuleId,
        identity: DepartedIdentity,
    ) {
        let module_record = self
            .records
            .module_mut(module)
            .expect("folded identity module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        departed.callers = departed.callers.saturating_add(1);
        if departed.identities.contains_key(&identity.caller) {
            return;
        }
        if departed.identities.len() < DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE
            && self.folded.folded_identities_global < DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL
        {
            departed.identities.insert(identity.caller, identity);
            self.folded.folded_identities_global =
                self.folded.folded_identities_global.saturating_add(1);
            return;
        }
        departed.identities_saturated = true;
        departed.identities_dropped = departed.identities_dropped.saturating_add(1);
    }

    /// Name one folded instance's join keys in its module's bounded
    /// map, mirroring [`Self::insert_departed_identity`]: a known
    /// instance keeps its first row, a new instance past the
    /// per-module or run-wide bound saturates and counts as dropped
    /// instead of growing.
    pub(crate) fn insert_folded_instance(
        &mut self,
        module: ModuleId,
        instance: RegistryInstanceId,
        caller: CallerId,
    ) {
        let module_record = self
            .records
            .module_mut(module)
            .expect("folded instance module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.folded_instances.contains_key(&instance) {
            return;
        }
        if departed.folded_instances.len() < MAX_FOLDED_INSTANCES_PER_MODULE
            && self.folded.folded_instances_global < MAX_FOLDED_INSTANCES_GLOBAL
        {
            departed.folded_instances.insert(instance, caller);
            self.folded.folded_instances_global =
                self.folded.folded_instances_global.saturating_add(1);
            return;
        }
        departed.folded_instances_saturated = true;
        departed.folded_instances_dropped = departed.folded_instances_dropped.saturating_add(1);
    }

    /// One caller's edges: a range query over the `(caller, module)` key,
    /// so per-caller projection is O(log E + edges of the caller), never a
    /// scan of every edge (C1b: callers grow to every provider user).
    pub(crate) fn edges_of(&self, caller: CallerId) -> impl Iterator<Item = &EdgeRecord> {
        self.records.edges_of(caller)
    }

    /// The enforced budgets (limits, occupancy, and loss counters render
    /// from these plus the table sizes).
    pub(crate) fn limits(&self) -> RegistryLimits {
        self.records.limits()
    }

    // Registry-side caller occupancy; workload tests pin adapter/registry agreement.
    #[cfg(test)]
    pub(crate) fn caller_count(&self) -> usize {
        self.records.caller_count()
    }

    pub(crate) fn module_count(&self) -> usize {
        self.records.module_count()
    }

    pub(crate) fn edge_count(&self) -> usize {
        self.records.edge_count()
    }

    /// Retained attach-endpoint census: the sum of admitted per-module
    /// endpoint counts. Only admitted modules with a count cost budget.
    pub(crate) fn endpoints_total(&self) -> usize {
        self.records.endpoints_total()
    }

    /// Per-resource refusal counts. Exact even when gap retention
    /// overflows — loss counters are not gaps.
    pub(crate) fn callers_refused(&self) -> u64 {
        self.records.callers_refused()
    }

    /// Late mapping notes refused for a retired caller incarnation
    /// (counted, never merged into a fresh caller row).
    pub(crate) fn retired_mapping_refusals(&self) -> u64 {
        self.retired.late_mappings()
    }

    pub(crate) fn modules_refused(&self) -> u64 {
        self.records.modules_refused()
    }

    pub(crate) fn edges_refused(&self) -> u64 {
        self.records.edges_refused()
    }

    pub(crate) fn endpoints_refused(&self) -> u64 {
        self.records.endpoints_refused()
    }

    /// Edges whose semantic label reads unknown: withheld edges, tracked
    /// edges whose feed established no mechanism/operation claim, and
    /// latched same-file double-load edges (retained claims, unknown
    /// label). One predicate with the label, so census and label agree
    /// (DR-09). Run evidence: folded edges stay counted.
    pub(crate) fn semantic_unknown_edges(&self) -> usize {
        #[cfg(test)]
        self.note_registry_visits(self.records.edge_count());
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        let live = self
            .records
            .edges()
            .filter(|edge| {
                edge.semantics
                    .as_ref()
                    .is_none_or(|state| state.label() != crate::semantics_edge::SEMANTIC_OBSERVED)
            })
            .count();
        self.records
            .modules()
            .filter_map(|module| module.departed_use.as_ref())
            .map(|departed| departed.semantic_unknown_edges as usize)
            .fold(live, usize::saturating_add)
    }

    /// Counter budget census: edges with observed entries (count or
    /// in-flight), and edges whose counter saturated at the cap.
    pub(crate) fn counter_census(&self) -> (usize, usize) {
        let mut observed = 0usize;
        let mut saturated = 0usize;
        #[cfg(test)]
        self.note_registry_visits(self.records.edge_count());
        for edge in self.records.edges() {
            if edge.entry_count > 0 || edge.entry_in_flight {
                observed = observed.saturating_add(1);
            }
            if edge.entry_saturated {
                saturated = saturated.saturating_add(1);
            }
        }
        // Run evidence, not a live census: folded edges stay observed.
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        for departed in self
            .records
            .modules()
            .filter_map(|module| module.departed_use.as_ref())
        {
            observed = observed.saturating_add(departed.entries_observed as usize);
            saturated = saturated.saturating_add(departed.entries_saturated as usize);
        }
        (observed, saturated)
    }

    /// The start of the last reading whose calls the row holds.
    pub(crate) fn counted_until_ns(&self, edge: &EdgeRecord) -> Option<u64> {
        // No coverage starts for a process that ended before its first count.
        let first_ns = edge.entry_first_seen_ns.filter(|_| edge.entry_count > 0);
        let since_ns = edge.coverage.counted_since_ns.or(first_ns)?;
        edge.coverage
            .counted_until_ns
            .map(|until_ns| until_ns.max(since_ns))
    }

    /// The edge's published usage coverage. Precedence: counted entries,
    /// then witnessed use, then a counting feed with no entries yet, then
    /// the watch (admitted modules only), then the uncovered reason.
    /// Positives come first, so loss or retirement never erases them.
    pub(crate) fn coverage(&self, edge: &EdgeRecord) -> UseCoverage {
        let coverage = &edge.coverage;
        if edge.entry_count > 0 {
            return UseCoverage::Counted {
                since_ns: coverage
                    .counted_since_ns
                    .or(edge.entry_first_seen_ns)
                    .unwrap_or(0),
                lossy: coverage.lossy(),
                pid_exit: coverage.clean_exit(),
            };
        }
        if let Some(first_ns) = coverage.witnessed_first_ns {
            return UseCoverage::Witnessed { first_ns };
        }
        if let Some(since_ns) = coverage.counted_since_ns {
            return UseCoverage::Counted {
                since_ns,
                lossy: coverage.lossy(),
                pid_exit: coverage.clean_exit(),
            };
        }
        let admitted = self
            .records
            .module(edge.module)
            .is_some_and(|module| module.admission == AdmissionState::Admitted);
        if !admitted {
            return UseCoverage::Unknown(UnknownReason::NotAdmitted);
        }
        match &coverage.watch {
            Watch::Watching { since_ns, until_ns } => UseCoverage::WatchedNoUse {
                since_ns: *since_ns,
                until_ns: *until_ns,
            },
            Watch::Unknown(reason) => UseCoverage::Unknown(reason.clone()),
            Watch::Unset => UseCoverage::Unknown(self.gap_log.uncovered_reason()),
        }
    }
}
