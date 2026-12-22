//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// How much of the semantic budget is in use.
    pub(crate) struct SemanticBudget {
        /// Live edges with materialized semantic state. The departed fold
        /// releases it (dropping the reducer refunds its resource charges),
        /// so freed budget admits new materializations; the folded claims
        /// survive in the departed aggregate.
        semantic_occupied: usize,
        /// Semantic keys refused: materializations past
        /// `max_semantic_states` plus per-edge keys past the S1 bounds.
        semantic_refused: u64,
    }
}

impl SemanticBudget {
    pub(crate) fn new() -> Self {
        Self {
            semantic_occupied: 0,
            semantic_refused: 0,
        }
    }

    /// Edges that hold semantic state.
    pub(crate) fn occupied(&self) -> usize {
        self.semantic_occupied
    }

    /// An edge with semantic state was folded.
    pub(crate) fn release(&mut self) {
        debug_assert!(self.semantic_occupied > 0);
        self.semantic_occupied = self.semantic_occupied.saturating_sub(1);
    }
}

owned_state! {
    /// What the capture receipts say per endpoint, and what is replayed at stop.
    pub(crate) struct RegistryCoverage {
        /// Detection instant of the last global health regression: a new
        /// watch interval never starts before it.
        last_health_regression_ns: Option<u64>,
        /// The producer stopped: every watch ended here and none starts.
        watches_ended_ns: Option<u64>,
        /// The capture scope went unproven (lifecycle evidence or scope
        /// custody lost): bound-pair growth stages nothing more (pending
        /// first-sight installs still land, now `lossy`), so every counted
        /// column is a lower bound — set by `NoteCountedLoss`, sticky for
        /// the capture, and honored by every later counted install and
        /// `Counted` note, including edges born after the loss.
        counted_loss: bool,
        /// The sticky counted loss is (so far) a clean PID-target exit
        /// only: set by `NoteCountedPidExit` when no loss of any kind came
        /// before, cleared by any generic loss (counted, refresh, or
        /// semantic). Honored alongside `counted_loss` for later installs.
        counted_clean_exit: bool,
        /// A generic counted loss (counted, refresh, or semantic) was ever
        /// staged. Refresh and semantic losses leave `counted_loss` alone
        /// (their scope is existing edges, not later installs), but they
        /// still void any exit-only claim, past and future.
        counted_generic_loss: bool,
        /// Coverage-note gaps already recorded, once per (caller, module,
        /// subject); bounded by the gap retention bound (past it the gap
        /// list is full and further gaps only count as suppressed).
        coverage_gap_memo: BTreeSet<(CallerId, ModuleKey, &'static str)>,
        /// Live (mapped, uncertain) edge counts per module,
        /// maintained at every edge insert, mapping transition and
        /// remove: module currency reads these instead of scanning
        /// all edges per touched module.
        module_mapping_counts: HashMap<ModuleId, (u32, u32)>,
        dirty_observe_pairs: BTreeSet<(CallerId, ModuleId)>,
    }
}

impl RegistryCoverage {
    pub(crate) fn new() -> Self {
        Self {
            last_health_regression_ns: None,
            watches_ended_ns: None,
            counted_loss: false,
            counted_clean_exit: false,
            counted_generic_loss: false,
            coverage_gap_memo: BTreeSet::new(),
            module_mapping_counts: HashMap::new(),
            dirty_observe_pairs: BTreeSet::new(),
        }
    }

    /// Something counted for the pair: its first-seen floor is settled
    /// again at the end of the publication.
    pub(crate) fn pair_changed(&mut self, caller: CallerId, module: ModuleId) {
        self.dirty_observe_pairs.insert((caller, module));
    }

    pub(crate) fn take_changed_pairs(&mut self) -> Vec<(CallerId, ModuleId)> {
        std::mem::take(&mut self.dirty_observe_pairs)
            .into_iter()
            .collect()
    }

    /// Records were lost for a reason other than the target's exit: no
    /// counted column may blame the exit alone, now or later.
    pub(crate) fn records_lost(&mut self) {
        self.counted_generic_loss = true;
        self.counted_clean_exit = false;
    }

    /// The counts themselves can no longer be proven complete.
    pub(crate) fn counts_lost(&mut self) {
        self.counted_loss = true;
        self.records_lost();
    }

    /// The counted process exited. That is the whole cause only while no
    /// other loss came first.
    pub(crate) fn counted_process_exited(&mut self) {
        if !self.counted_generic_loss && !self.counted_loss {
            self.counted_clean_exit = true;
        }
        self.counted_loss = true;
    }

    /// Whether counts are lower bounds, and whether a clean exit is why.
    pub(crate) fn count_loss(&self) -> (bool, bool) {
        (self.counted_loss, self.counted_clean_exit)
    }

    /// End every watch; false when they already ended.
    pub(crate) fn end_watches(&mut self, at_ns: u64) -> bool {
        if self.watches_ended_ns.is_some() {
            return false;
        }
        self.watches_ended_ns = Some(at_ns);
        true
    }

    /// Health regressed: no watch starts before `restart_ns`.
    pub(crate) fn health_regressed(&mut self, restart_ns: u64) {
        self.last_health_regression_ns = Some(
            self.last_health_regression_ns
                .map_or(restart_ns, |last| last.max(restart_ns)),
        );
    }
}

impl CallerRegistry {
    pub(super) fn coverage_edge(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
    ) -> Option<&mut EdgeRecord> {
        let id = self.modules_by_key.get(module).copied();
        if let Some(id) = id
            && self.edges.contains_key(&(caller, id))
        {
            return self.edges.get_mut(&(caller, id));
        }
        self.push_coverage_gap(
            caller,
            module,
            id,
            COVERAGE_WITHOUT_MAPPING,
            "usage coverage never invents mappings; the note was dropped".into(),
        );
        None
    }

    /// One coverage-note gap, recorded once per (caller, module, subject)
    /// so a producer repeating a bad note every pass cannot flood the gap
    /// retention bound.
    pub(super) fn push_coverage_gap(
        &mut self,
        caller: CallerId,
        key: &ModuleKey,
        module: Option<ModuleId>,
        subject: &'static str,
        reason: String,
    ) {
        let memo = (caller, key.clone(), subject);
        if self.coverage.coverage_gap_memo.contains(&memo) {
            return;
        }
        if self.coverage.coverage_gap_memo.len() < self.limits.max_gaps {
            self.coverage.coverage_gap_memo.insert(memo);
        }
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module,
            pid: None,
            subject: subject.into(),
            reason: with_key(reason, module, key),
            budget: None,
            units: None,
        });
    }

    pub(super) fn apply_coverage(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        note: CoverageNote,
    ) {
        let retired = self.retired.contains(caller);
        let admitted = self
            .modules_by_key
            .get(module)
            .and_then(|id| self.modules.get(id))
            .is_some_and(|record| record.admission == AdmissionState::Admitted);
        let module_id = self.modules_by_key.get(module).copied();
        let regression = self.coverage.last_health_regression_ns;
        let ended = self.coverage.watches_ended_ns.is_some();
        let counted_loss = self.coverage.counted_loss;
        let counted_clean_exit = self.coverage.counted_clean_exit;
        let positive = matches!(
            note,
            CoverageNote::Counted { .. } | CoverageNote::Watched { .. }
        );
        if positive && !admitted && module_id.is_some() {
            // Counting and watching both mean "instrumented": a module
            // whose admission is not admitted has neither, so the note is
            // a producer error and its zero stays unknown.
            if self.coverage_edge(caller, module).is_some() {
                self.push_coverage_gap(
                    caller,
                    module,
                    module_id,
                    COVERAGE_UNADMITTED,
                    "a coverage note named a module whose admission is not admitted; its usage stays unknown"
                        .into(),
                );
            }
            return;
        }
        let Some(edge) = self.coverage_edge(caller, module) else {
            return;
        };
        let coverage = &mut edge.coverage;
        match note {
            CoverageNote::Counted { .. } | CoverageNote::Watched { .. } if retired => {
                // The caller retired before this note: it covers nothing
                // that is still observable. An edge with no coverage at
                // all says so; existing coverage stays as it was.
                if coverage.counted_since_ns.is_none() && coverage.watch == Watch::Unset {
                    coverage.watch = Watch::Unknown(UnknownReason::RetiredBeforeCoverage);
                }
            }
            CoverageNote::Counted { since_ns } => {
                // Positive history: the first counting start stands.
                coverage.counted_since_ns = Some(
                    coverage
                        .counted_since_ns
                        .map_or(since_ns, |was| was.min(since_ns)),
                );
                if counted_loss {
                    if !coverage.lossy {
                        coverage.clean_exit = counted_clean_exit;
                    }
                    coverage.lossy = true;
                }
            }
            CoverageNote::Watched { since_ns } => {
                if ended
                    || coverage.use_before_admission
                    || matches!(coverage.watch, Watch::Watching { .. })
                {
                    // An ongoing watch keeps its earliest start; a frozen
                    // one is a fact; after the end nothing starts.
                } else {
                    // A new interval (also after a demotion: the demoted
                    // interval stays demoted) never starts before the
                    // last regression's detecting read.
                    let since_ns = regression.map_or(since_ns, |at| since_ns.max(at));
                    coverage.watch = Watch::Watching {
                        since_ns,
                        until_ns: None,
                    };
                    coverage.demoted = false;
                }
            }
            CoverageNote::Unknown(reason) => {
                let frozen = matches!(
                    coverage.watch,
                    Watch::Watching {
                        until_ns: Some(_),
                        ..
                    }
                );
                if !coverage.demoted && !frozen {
                    coverage.watch = Watch::Unknown(reason);
                }
            }
        }
    }

    /// I2: a retained module's admission follows later verdicts, rising
    /// only (`unresolved` < `refused` < `admitted`). A rise replaces the
    /// verdict, charges the endpoint census, keeps the change in
    /// `admission_history`, and records a gap; the same state refreshes
    /// the class, endpoint count, and reasons (the attach set's latest
    /// disclosure); a lower state never demotes it, so records never
    /// flap and an instrumented module never reads refused.
    pub(super) fn follow_admission(
        &mut self,
        id: ModuleId,
        caller: CallerId,
        pid: u32,
        info: &ModuleInfo,
        at_ns: u64,
    ) {
        const fn rank(state: AdmissionState) -> u8 {
            match state {
                AdmissionState::Unresolved => 0,
                AdmissionState::Refused => 1,
                AdmissionState::Admitted => 2,
            }
        }
        let record = self.modules.get_mut(&id).expect("indexed module");
        let from = record.admission;
        if rank(info.admission) < rank(from) {
            // Never demoted, but never silent: the ignored verdict is
            // disclosed in the reasons (deduplicated, bounded).
            let detail = if info.admission_reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", info.admission_reasons.join("; "))
            };
            let note = format!(
                "a later verdict read {}{detail} and was not applied: the {} verdict stands",
                info.admission.label(),
                from.label(),
            );
            if record.admission_reasons.len() < MAX_ADMISSION_REASONS
                && !record.admission_reasons.contains(&note)
            {
                record.admission_reasons.push(note);
            }
            return;
        }
        let cost = |state: AdmissionState, endpoints: Option<usize>| match state {
            AdmissionState::Admitted => endpoints.unwrap_or(0),
            AdmissionState::Refused | AdmissionState::Unresolved => 0,
        };
        let old_cost = cost(from, record.admission_endpoints);
        let new_cost = cost(info.admission, info.admission_endpoints);
        record.admission = info.admission;
        record.admission_class = info.admission_class.clone();
        record.admission_endpoints = info.admission_endpoints;
        record.admission_reasons = info.admission_reasons.clone();
        // The record is retained already: the census follows the verdict
        // and never refuses it (the attach set is the authority).
        self.endpoints_total = self
            .endpoints_total
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if info.admission == from {
            return;
        }
        record.admission_history.push(AdmissionChange {
            from,
            to: info.admission,
            at_ns,
        });
        let reasons = if info.admission_reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", info.admission_reasons.join("; "))
        };
        let reason = format!(
            "{}: admission changed from {} to {}{reasons}",
            info.path,
            from.label(),
            info.admission.label(),
        );
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module: Some(id),
            pid: Some(pid),
            subject: "module admission changed".into(),
            reason,
            budget: None,
            units: None,
        });
    }

    pub(super) fn apply_entries(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        delta: u64,
        at_ns: u64,
    ) -> EntryOutcome {
        if self.retired.contains(caller) {
            return EntryOutcome::FrozenRetired;
        }
        let Some(id) = self.modules_by_key.get(module).copied() else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "entry without mapping evidence".into(),
                reason: "observed entries never invent mappings; the batch was dropped".into(),
                budget: None,
                units: None,
            });
            return EntryOutcome::UnknownEdge;
        };
        self.coverage.dirty_observe_pairs.insert((caller, id));
        let counted_loss = self.coverage.counted_loss;
        let counted_clean_exit = self.coverage.counted_clean_exit;
        let Some(edge) = self.edges.get_mut(&(caller, id)) else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: Some(id),
                pid: None,
                subject: "entry without mapping evidence".into(),
                reason: "observed entries never invent mappings; the batch was dropped".into(),
                budget: None,
                units: None,
            });
            return EntryOutcome::UnknownEdge;
        };
        if counted_loss {
            if !edge.coverage.lossy {
                edge.coverage.clean_exit = counted_clean_exit;
            }
            edge.coverage.lossy = true;
        }
        let (count, overflowed) = edge.entry_count.overflowing_add(delta);
        if count > edge.entry_count {
            edge.entry_rose_pass = self.publication.entry_pass();
        }
        if count == MAX_EDGE_ENTRY_COUNT || overflowed {
            edge.entry_count = MAX_EDGE_ENTRY_COUNT;
            edge.entry_saturated = true;
        } else {
            edge.entry_count = count;
        }
        if edge.entry_first_seen_ns.is_none() {
            edge.entry_first_seen_ns = Some(at_ns);
        }
        // Recency survives saturation: the count stops, last-seen does not.
        edge.entry_last_seen_ns = Some(at_ns);
        EntryOutcome::Recorded
    }

    /// Feed one semantic call to its edge's reducer. Retired callers
    /// are frozen (the call is dropped, like late entries); calls
    /// without mapping evidence never invent edges (a named gap);
    /// first observation materializes the edge's state within the
    /// `max_semantic_states` budget (past it: a refusal gap plus the
    /// loss counter, never an eviction of retained state).
    pub(super) fn apply_semantic(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        call: &SemanticCall,
    ) {
        if self.retired.contains(caller) {
            return;
        }
        let Some(id) = self.modules_by_key.get(module).copied() else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic call without mapping evidence".into(),
                reason: "observed calls never invent mappings; the call was dropped".into(),
                budget: None,
                units: None,
            });
            return;
        };
        if !self.edges.contains_key(&(caller, id)) {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: Some(id),
                pid: None,
                subject: "semantic call without mapping evidence".into(),
                reason: "observed calls never invent mappings; the call was dropped".into(),
                budget: None,
                units: None,
            });
            return;
        }
        let needs_materialize = self
            .edges
            .get(&(caller, id))
            .is_some_and(|edge| edge.semantics.is_none());
        if needs_materialize {
            if self.semantic_budget.semantic_occupied + self.instance_semantic_occupied()
                >= self.limits.max_semantic_states
            {
                self.semantic_budget.semantic_refused =
                    self.semantic_budget.semantic_refused.saturating_add(1);
                let refusal = BudgetRefusal {
                    resource: "semantic_state",
                    limit: self.limits.max_semantic_states,
                    requested: self.semantic_budget.semantic_occupied
                        + self.instance_semantic_occupied()
                        + 1,
                };
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: Some(id),
                    pid: None,
                    subject: "semantic state capacity exhausted".into(),
                    reason: format!(
                        "the registry retains at most {} semantic states (requested state {}); the call was dropped",
                        refusal.limit, refusal.requested,
                    ),
                    budget: Some(refusal),
                    units: None,
                });
                return;
            }
            let reducer = match EdgeSemantics::with_resources(&self.semantic_resources) {
                Ok(reducer) => reducer,
                Err(refusal) => {
                    self.refuse_semantic_resource(caller, id, refusal);
                    return;
                }
            };
            self.edges
                .get_mut(&(caller, id))
                .expect("edge resolved above")
                .semantics = Some(reducer);
            self.semantic_budget.semantic_occupied =
                self.semantic_budget.semantic_occupied.saturating_add(1);
        }
        let edge = self
            .edges
            .get_mut(&(caller, id))
            .expect("edge resolved above");
        // Same-file double-load (F7b): the call happened, but no one
        // instance can own it — it establishes no claim.
        let unattributed;
        let call = if edge.double_loaded {
            unattributed = SemanticCall {
                attributable: false,
                ..call.clone()
            };
            &unattributed
        } else {
            call
        };
        let refused = edge
            .semantics
            .as_mut()
            .expect("semantic state materialized above")
            .observe_with_resources(call);
        match refused {
            Ok(refused) => {
                self.semantic_budget.semantic_refused = self
                    .semantic_budget
                    .semantic_refused
                    .saturating_add(refused)
            }
            Err(refusal) => self.refuse_semantic_resource(caller, id, refusal),
        }
    }

    pub(super) fn refuse_semantic_resource(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        refusal: crate::semantics_edge::resources::SemanticResourceRefusal,
    ) {
        self.semantic_budget.semantic_refused =
            self.semantic_budget.semantic_refused.saturating_add(1);
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module: Some(module),
            pid: None,
            subject: "semantic resource capacity exhausted".into(),
            reason: "semantic_resource_capacity".into(),
            budget: Some(BudgetRefusal {
                resource: "semantic_resource",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
            units: None,
        });
    }

    pub(super) fn apply_retire(
        &mut self,
        caller: CallerId,
        reason: String,
        at_ns: u64,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let _ = at_ns;
        self.retired.insert(caller);
        self.invalidate_physical_instances(caller, None, true, shared);
        let mut modules = BTreeSet::new();
        // One caller's range only; transitions replay after the
        // range borrow ends so the counts stay exact.
        let mut ended = Vec::new();
        #[cfg(test)]
        self.note_registry_visits(
            self.edges
                .range((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
                .count(),
        );
        for (_, edge) in self
            .edges
            .range_mut((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
        {
            if !matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain) {
                continue;
            }
            let was = edge.mapping;
            edge.mapping = MappingState::Ended;
            edge.mapping_reason = Some(reason.clone());
            // A retired edge keeps its claims (retained evidence) but
            // its live operations end unknown (C2) — retirement proves
            // an end, never a completion.
            if let Some(state) = edge.semantics.as_mut() {
                state.invalidate();
            }
            modules.insert(edge.module);
            ended.push((edge.module, was));
        }
        for (module, was) in ended {
            self.note_edge_mapping_transition(module, was, MappingState::Ended);
        }
        for module in modules {
            self.recompute_module(module);
        }
    }

    /// Count one fresh edge's mapping (single owner with the
    /// edge insert): mapped and uncertain edges hold the module's
    /// currency; ended edges hold nothing.
    pub(super) fn note_edge_mapping_insert(&mut self, module: ModuleId, mapping: MappingState) {
        if matches!(mapping, MappingState::Mapped | MappingState::Uncertain) {
            let counts = self
                .coverage
                .module_mapping_counts
                .entry(module)
                .or_insert((0, 0));
            if mapping == MappingState::Mapped {
                counts.0 = counts.0.saturating_add(1);
            } else {
                counts.1 = counts.1.saturating_add(1);
            }
        }
    }

    /// Uncount one removed edge's mapping (single owner with the
    /// edge remove).
    pub(super) fn note_edge_mapping_remove(&mut self, module: ModuleId, mapping: MappingState) {
        if !matches!(mapping, MappingState::Mapped | MappingState::Uncertain) {
            return;
        }
        let Some(counts) = self.coverage.module_mapping_counts.get_mut(&module) else {
            debug_assert!(false, "every counted edge was inserted counted");
            return;
        };
        if mapping == MappingState::Mapped {
            counts.0 = counts.0.saturating_sub(1);
        } else {
            counts.1 = counts.1.saturating_sub(1);
        }
        if *counts == (0, 0) {
            self.coverage.module_mapping_counts.remove(&module);
        }
    }

    /// Move one edge's mapping between currency buckets (single
    /// owner with every mapping write): a no-op transition counts
    /// nothing.
    pub(super) fn note_edge_mapping_transition(
        &mut self,
        module: ModuleId,
        was: MappingState,
        now: MappingState,
    ) {
        if was == now {
            return;
        }
        self.note_edge_mapping_remove(module, was);
        self.note_edge_mapping_insert(module, now);
    }

    /// The currency counts match a rebuild from the edge map
    /// (tests only): zero-count modules hold no entry.
    #[cfg(test)]
    pub(crate) fn module_mapping_counts_match_rebuild_for_test(&self) -> bool {
        let mut rebuilt: HashMap<ModuleId, (u32, u32)> = HashMap::new();
        for edge in self.edges.values() {
            match edge.mapping {
                MappingState::Mapped => {
                    rebuilt.entry(edge.module).or_insert((0, 0)).0 += 1;
                }
                MappingState::Uncertain => {
                    rebuilt.entry(edge.module).or_insert((0, 0)).1 += 1;
                }
                MappingState::Ended => {}
            }
        }
        rebuilt == self.coverage.module_mapping_counts
    }

    /// Module mapping currency from its edges: mapped while any edge
    /// maps it, unloaded once a complete rescan proved it gone (sticky
    /// until a mapping returns), unknown when no live mapping evidence
    /// remains — never a confident label on missing evidence. The
    /// currency counts replace the whole-map sweep; pure probes.
    pub(super) fn recompute_module(&mut self, module: ModuleId) {
        let (mapped, uncertain) = self
            .coverage
            .module_mapping_counts
            .get(&module)
            .copied()
            .unwrap_or((0, 0));
        let (any_mapped, any_uncertain) = (mapped > 0, uncertain > 0);
        let Some(record) = self.modules.get_mut(&module) else {
            return;
        };
        record.lifecycle = if any_mapped {
            ModuleLifecycle::Mapped
        } else if record.unloaded_observed && !any_uncertain {
            ModuleLifecycle::Unloaded
        } else {
            ModuleLifecycle::Unknown
        };
    }

    pub(super) fn apply_absent(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let _ = at_ns;
        let transition = {
            let Some(edge) = self.edges.get_mut(&(caller, module)) else {
                return;
            };
            if edge.mapping != MappingState::Mapped && edge.mapping != MappingState::Uncertain {
                return;
            }
            let was = edge.mapping;
            if !complete_scan {
                edge.mapping = MappingState::Uncertain;
                edge.mapping_reason = Some(
                    "the module was absent from an incomplete scan; the mapping is neither confirmed nor refuted"
                        .into(),
                );
            } else {
                if edge.mapping == MappingState::Mapped {
                    edge.mapping_interruptions = edge.mapping_interruptions.saturating_add(1);
                }
                edge.mapping = MappingState::Ended;
                edge.mapping_reason =
                    Some("the module was absent from a complete rescan of the live caller".into());
            }
            // Absence ends "right now": ended or uncertain, the live
            // operations lose their proven edge and end unknown (C2).
            if let Some(state) = edge.semantics.as_mut() {
                state.invalidate();
            }
            (was != edge.mapping).then_some((was, edge.mapping))
        };
        if let Some((was, now)) = transition {
            self.note_edge_mapping_transition(module, was, now);
        }
        self.invalidate_physical_instances(caller, Some(module), complete_scan, shared);
        // The module unloaded only when no edge still maps it or could:
        // mapped and uncertain edges both block the verdict (an
        // incomplete scan just marked this edge uncertain, so it
        // always blocks here). The currency counts probe this; the
        // transition above already landed.
        let still_possible = self
            .coverage
            .module_mapping_counts
            .get(&module)
            .is_some_and(|(mapped, uncertain)| *mapped > 0 || *uncertain > 0);
        if !still_possible && let Some(record) = self.modules.get_mut(&module) {
            record.unloaded_observed = true;
        }
        self.recompute_module(module);
    }
}

impl CallerRegistry {
    /// Edges with materialized semantic state (the `semantic_state`
    /// budget occupancy). Zero while capture stays withheld.
    pub(crate) fn semantic_occupied(&self) -> usize {
        self.semantic_budget.semantic_occupied
    }

    /// Semantic keys refused past budget (the `semantic_state` loss
    /// counter — exact even when gap retention overflows).
    pub(crate) fn semantic_refused(&self) -> u64 {
        self.semantic_budget.semantic_refused
    }
}
