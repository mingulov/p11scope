//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl CallerRegistry {
    pub(super) fn apply(
        &mut self,
        mutation: Mutation,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        match mutation {
            Mutation::NoteInstance(input) => {
                self.apply_instance(input, None, ledger.as_deref_mut())
            }
            Mutation::ObserveInstanceSemantic(input) => {
                self.apply_instance_call(input, ledger.as_deref_mut())
            }
            Mutation::InstanceSemanticLoss(input) => {
                self.apply_instance_loss(input, ledger.as_deref_mut())
            }
            Mutation::RetireInstance(input) => {
                self.apply_instance_retirement(input, ledger.as_deref_mut())
            }
            Mutation::NoteMapping {
                admitted,
                info,
                evidence,
                at_ns,
            } => self.apply_mapping(admitted, info, evidence, at_ns),
            Mutation::ObserveEntries {
                caller,
                module,
                delta,
                at_ns,
            } => {
                let _ = self.apply_entries(caller, &module, delta, at_ns);
            }
            Mutation::SetInFlight {
                caller,
                module,
                in_flight,
            } => {
                if let Some(id) = self.modules_by_key.get(&module).copied()
                    && let Some(edge) = self.edges.get_mut(&(caller, id))
                {
                    edge.entry_in_flight = in_flight;
                }
            }
            Mutation::ObserveSemantic {
                caller,
                module,
                call,
            } => self.apply_semantic(caller, &module, &call),
            Mutation::NoteSemanticLoss { reason } => {
                // Generic loss: no counted column may claim an
                // exit-only cause, now or later.
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    if let Some(state) = edge.semantics.as_mut() {
                        state.invalidate();
                    }
                    // Lost call records make every counted column a
                    // lower bound: a counted zero is no longer a fact.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "semantic capture loss".into(),
                    reason,
                    budget: None,
                    units: None,
                });
            }
            Mutation::NoteRefreshLoss { reason } => {
                // Generic loss: no counted column may claim an
                // exit-only cause, now or later.
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    // A failed or skipped count re-read leaves every
                    // counted column a lower bound: observed counts
                    // stand, quiet claims do not.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "native count refresh loss".into(),
                    reason,
                    budget: None,
                    units: None,
                });
            }
            Mutation::NoteCountedLoss => {
                // Sticky for the capture: every later counted install
                // and `Counted` note honors it, including edges born
                // after the loss. Generic: no exit-only claim survives.
                self.counted_loss = true;
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    // The capture scope went unproven: bound-pair growth
                    // stages nothing more (pending first-sight installs
                    // still land, now lossy), so every counted column
                    // is a lower bound. Observed counts stand; the
                    // lifecycle/custody gap discloses the cause.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
            }
            Mutation::NoteCountedPidExit => {
                // Sticky for the capture like `NoteCountedLoss`, with
                // the exit-only cause: honored only when no generic
                // loss of any kind came before (a later one still
                // clears it).
                if !self.counted_generic_loss && !self.counted_loss {
                    self.counted_clean_exit = true;
                }
                self.counted_loss = true;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    // The PID target exited cleanly: the count ran
                    // until the exit and is a lower bound. An edge
                    // already lossy keeps its earlier cause; a fresh
                    // edge names the exit.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        if !edge.coverage.lossy {
                            edge.coverage.clean_exit = true;
                        }
                        edge.coverage.lossy = true;
                    }
                }
            }
            Mutation::NoteWitness {
                caller,
                module,
                first_ns,
            } => {
                if let Some(edge) = self.coverage_edge(caller, &module) {
                    let first = edge
                        .coverage
                        .witnessed_first_ns
                        .map_or(first_ns, |was| was.min(first_ns));
                    edge.coverage.witnessed_first_ns = Some(first);
                }
                if let Some(id) = self.modules_by_key.get(&module).copied() {
                    self.dirty_observe_pairs.insert((caller, id));
                }
            }
            Mutation::NoteBoundWitness {
                caller,
                modules,
                first_ns,
            } => self.apply_bound_witness(caller, &modules, first_ns),
            Mutation::NoteUnprovenSeedExcluded { caller, modules } => {
                self.apply_unproven_seed_excluded(caller, &modules)
            }
            Mutation::NoteUnboundWitness {
                modules,
                first_ns,
                reason,
                entries,
                image,
            } => match modules.as_slice() {
                [key] => {
                    self.apply_unbound_use(
                        key,
                        first_ns,
                        reason.code(),
                        reason.text(),
                        true,
                        entries,
                        image,
                    );
                }
                [] => self.witness_placement.unresolved += 1,
                shared => self.apply_shared_endpoint(shared, reason.text()),
            },
            Mutation::NoteUnresolvedWitness => self.witness_placement.unresolved += 1,
            Mutation::NoteUseBeforeAdmission {
                caller,
                module,
                reason,
            } => {
                // A key no module holds names no edge (`Some(None)`).
                let module = module.map(|key| self.modules_by_key.get(&key).copied());
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for ((_, id), edge) in self.edges.range_mut((caller, ModuleId(0))..) {
                    if edge.caller != caller {
                        break;
                    }
                    if module.is_some_and(|wanted| wanted != Some(*id)) {
                        continue;
                    }
                    edge.coverage.use_before_admission = true;
                    // A demotion's loss reason (a regression or lifecycle
                    // loss already made the watch unknown) stays: the
                    // flag alone keeps any watch from starting again.
                    if !(edge.coverage.demoted && matches!(edge.coverage.watch, Watch::Unknown(_)))
                    {
                        edge.coverage.demoted = true;
                        edge.coverage.watch = Watch::Unknown(reason.clone());
                    }
                }
            }
            Mutation::NoteWitnessCensus { census } => self.witness_census = census,
            Mutation::NoteCoverage {
                caller,
                module,
                note,
            } => self.apply_coverage(caller, &module, note),
            Mutation::NotePendingCount {
                pending_id,
                caller,
                modules,
                count,
                first_ns,
                last_ns,
                since_ns,
                base,
            } => self.apply_pending_count(
                pending_id, caller, &modules, count, first_ns, last_ns, since_ns, base,
            ),
            Mutation::NoteCountedUse {
                caller,
                module,
                count,
                first_ns,
                last_ns,
                base,
            } => {
                if base > 0 {
                    self.apply_demoted_use(caller, &module, count, first_ns, last_ns, base);
                } else {
                    self.apply_counted_install(caller, &module, count, first_ns, last_ns);
                }
            }
            Mutation::NotePairsUncounted { reason, at_ns } => {
                let mut demoted = 0usize;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    // An interval frozen before the evidence stands.
                    if matches!(edge.coverage.watch, Watch::Watching { until_ns, .. }
                        if until_ns.is_none_or(|until| until > at_ns))
                    {
                        edge.coverage.watch =
                            Watch::Unknown(UnknownReason::Uncounted(reason.clone()));
                        edge.coverage.demoted = true;
                        demoted += 1;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: PAIRS_UNCOUNTED_SUBJECT.into(),
                    reason: format!(
                        "{reason}; the failure cannot be localized to one pair, so {demoted} watched no-use {} read uncounted (no watch starts again in this capture)",
                        if demoted == 1 { "edge" } else { "edges" },
                    ),
                    budget: None,
                    units: None,
                });
            }
            Mutation::EndWatches { reason, at_ns } => {
                if self.watches_ended_ns.is_none() {
                    self.watches_ended_ns = Some(at_ns);
                    #[cfg(test)]
                    self.note_registry_visits(self.edges.len());
                    for edge in self.edges.values_mut() {
                        if let Watch::Watching {
                            since_ns,
                            until_ns: None,
                        } = edge.coverage.watch
                        {
                            edge.coverage.watch = if at_ns > since_ns {
                                Watch::Watching {
                                    since_ns,
                                    until_ns: Some(at_ns),
                                }
                            } else {
                                // No clean instant proved any of it.
                                edge.coverage.demoted = true;
                                Watch::Unknown(UnknownReason::Loss(reason.clone()))
                            };
                        }
                    }
                }
            }
            Mutation::NoteHealthRegression {
                subject,
                reason,
                at_ns,
                detected_ns,
                restartable,
            } => {
                let restart = detected_ns.max(at_ns);
                self.last_health_regression_ns = Some(
                    self.last_health_regression_ns
                        .map_or(restart, |last| last.max(restart)),
                );
                let mut demoted = 0usize;
                #[cfg(test)]
                self.note_registry_visits(self.edges.len());
                for edge in self.edges.values_mut() {
                    // An interval frozen before the drop window stands.
                    if matches!(edge.coverage.watch, Watch::Watching { until_ns, .. }
                        if until_ns.is_none_or(|until| until > at_ns))
                    {
                        edge.coverage.watch = Watch::Unknown(UnknownReason::Loss(reason.clone()));
                        edge.coverage.demoted = true;
                        demoted += 1;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: subject.into(),
                    reason: format!(
                        "{reason}; the failure cannot be localized, so {demoted} watched no-use {} demoted to unknown ({})",
                        if demoted == 1 { "edge was" } else { "edges were" },
                        if restartable {
                            "a new watch may start only from the detecting read on"
                        } else {
                            "no watch starts again in this capture"
                        }
                    ),
                    budget: None,
                    units: None,
                });
            }
            Mutation::RetireCaller {
                caller,
                reason,
                at_ns,
            } => self.apply_retire(caller, reason, at_ns, ledger.as_deref_mut()),
            Mutation::NoteModuleAbsent { absent, at_ns } => self.apply_absent(
                absent.caller(),
                absent.module(),
                absent.complete(),
                at_ns,
                ledger.as_deref_mut(),
            ),
            Mutation::NoteMemberUnscanned { caller } => {
                let mut modules = BTreeSet::new();
                // One caller's range only; transitions replay
                // after the range borrow ends so the counts stay
                // exact.
                let mut demoted = Vec::new();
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
                    if edge.mapping != MappingState::Mapped {
                        continue;
                    }
                    edge.mapping = MappingState::Uncertain;
                    edge.mapping_reason = Some(
                        "member was not scanned this pass; the mapping is neither confirmed nor refuted"
                            .into(),
                    );
                    // Lifecycle evidence is missing: "right now"
                    // operation claims no longer have a proven edge
                    // beneath them, so they end unknown (C2).
                    if let Some(state) = edge.semantics.as_mut() {
                        state.invalidate();
                    }
                    modules.insert(edge.module);
                    demoted.push(edge.module);
                }
                for module in demoted {
                    self.note_edge_mapping_transition(
                        module,
                        MappingState::Mapped,
                        MappingState::Uncertain,
                    );
                }
                for module in modules {
                    self.invalidate_physical_instances(
                        caller,
                        Some(module),
                        false,
                        ledger.as_deref_mut(),
                    );
                    self.recompute_module(module);
                }
            }
            Mutation::RecordGap {
                gap,
                terminal,
                aggregate,
                repeats,
            } => self.push_gap_repeated(gap, terminal, aggregate, repeats),
            Mutation::RecordNote {
                gap,
                kind,
                terminal,
            } => self.push_gap_classified(gap, terminal, false, GapClass::Note(kind)),
            Mutation::ClassifyGap { gap, class } => {
                if let Some(&index) = self.gap_index.get(&gap) {
                    self.gap_classes[index] = class;
                }
            }
            Mutation::RecordAggregatedUnrouted {
                subject,
                total,
                labels,
                bindings,
            } => self.push_aggregated_unrouted(subject, total, labels, bindings),
            Mutation::RecordAggregatedExhaustion {
                deferrals,
                max_attempted,
                limit,
            } => self.push_aggregated_exhaustion(deferrals, max_attempted, limit),
            Mutation::DiscloseSettledAggregates => self.disclose_settled_aggregates(),
            Mutation::RecordAggregatedShed {
                subject,
                total,
                note,
            } => self.push_aggregated_shed(subject, total, note),
            Mutation::RecordKeyedGap {
                key,
                caller,
                pid,
                subject,
                reason,
                budget,
                terminal,
            } => {
                let module = self.modules_by_key.get(&key).copied();
                self.push_gap_as(
                    RegistryGap {
                        caller,
                        module,
                        pid,
                        subject,
                        reason,
                        budget,
                        units: None,
                    },
                    terminal,
                    false,
                );
            }
        }
    }

    pub(super) fn apply_mapping(
        &mut self,
        admitted: Admitted,
        info: ModuleInfo,
        evidence: MappingEvidence,
        at_ns: u64,
    ) {
        let (caller, pid) = (admitted.caller(), admitted.pid());
        if self.retired.contains(caller) {
            self.retired_mapping_refusals = self.retired_mapping_refusals.saturating_add(1);
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "mapping for a retired caller".into(),
                reason:
                    "the caller incarnation retired; late mapping evidence was dropped, not merged"
                        .into(),
                budget: None,
                units: None,
            });
            return;
        }
        if !self.callers.contains(&caller) {
            if self.callers.len() >= self.limits.max_callers {
                self.callers_refused = self.callers_refused.saturating_add(1);
                let refusal = BudgetRefusal {
                    resource: "callers",
                    limit: self.limits.max_callers,
                    requested: self.callers.len() + 1,
                };
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: Some(pid),
                    subject: "caller capacity exhausted".into(),
                    reason: format!(
                        "the registry retains at most {} callers (requested caller {}); the mapping was dropped",
                        refusal.limit, refusal.requested,
                    ),
                    budget: Some(refusal),
                    units: None,
                });
                return;
            }
            self.callers.insert(caller);
        }
        if matches!(info.key, ModuleKey::Unidentified { .. }) {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: self.modules_by_key.get(&info.key).copied(),
                pid: Some(pid),
                subject: "module identity uncertain".into(),
                reason: format!(
                    "no comparable file identity for {}; the edge is keyed by path and distinct objects sharing it would merge",
                    info.path
                ),
                budget: None,
                units: None,
            });
        }
        let module = match self.modules_by_key.get(&info.key).copied() {
            Some(id) => {
                let record = self.modules.get_mut(&id).expect("indexed module");
                record.paths.insert(info.path.clone());
                // Admission follows the attach set's authoritative verdict
                // (I2): a module the run's attach set admits after a first
                // refusal reads admitted, with the change kept as history
                // and a gap — an instrumented module never reads refused.
                self.follow_admission(id, caller, pid, &info, at_ns);
                id
            }
            None => {
                if self.modules.len() >= self.limits.max_modules {
                    self.modules_refused = self.modules_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "modules",
                        limit: self.limits.max_modules,
                        requested: self.modules.len() + 1,
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "module capacity exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} modules (requested module {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
                // The endpoint census charges only admitted modules with a
                // count. Over budget, the new module is refused with a
                // named gap; retained modules and their edges are untouched.
                let cost = match info.admission {
                    AdmissionState::Admitted => info.admission_endpoints.unwrap_or(0),
                    AdmissionState::Refused | AdmissionState::Unresolved => 0,
                };
                if self.endpoints_total.saturating_add(cost) > self.limits.max_endpoints {
                    self.endpoints_refused = self.endpoints_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "endpoints",
                        limit: self.limits.max_endpoints,
                        requested: self.endpoints_total.saturating_add(cost),
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "endpoint budget exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} attach endpoints (requested {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
                let id = ModuleId(self.next_module);
                self.next_module = self.next_module.saturating_add(1);
                let mut paths = BTreeSet::new();
                paths.insert(info.path.clone());
                self.endpoints_total = self.endpoints_total.saturating_add(cost);
                self.modules.insert(
                    id,
                    ModuleRecord {
                        id,
                        key: info.key.clone(),
                        paths,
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
        };
        match self.edges.get_mut(&(caller, module)) {
            Some(edge) => {
                let was = edge.mapping;
                if was != MappingState::Mapped {
                    edge.mapping = MappingState::Mapped;
                    edge.mapping_reason = None;
                }
                edge.mapping_evidence = evidence;
                edge.mapping_last_seen_ns = at_ns;
                if was != MappingState::Mapped {
                    self.note_edge_mapping_transition(module, was, MappingState::Mapped);
                }
            }
            None => {
                if self.edges.len() >= self.limits.max_edges {
                    self.edges_refused = self.edges_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "edges",
                        limit: self.limits.max_edges,
                        requested: self.edges.len() + 1,
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: Some(module),
                        pid: Some(pid),
                        subject: "edge capacity exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} edges (requested edge {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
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
                        entry_count: 0,
                        entry_saturated: false,
                        entry_first_seen_ns: None,
                        entry_last_seen_ns: None,
                        entry_in_flight: false,
                        entry_rose_pass: 0,
                        semantics: None,
                        double_loaded: false,
                        coverage: EdgeCoverage::default(),
                    },
                );
                self.note_edge_mapping_insert(module, MappingState::Mapped);
            }
        }
        // A reload returns the module to mapped; the unload history stays.
        if let Some(record) = self.modules.get_mut(&module) {
            record.lifecycle = ModuleLifecycle::Mapped;
        }
        self.apply_double_load(caller, module, pid, info.double_loaded);
    }
}
