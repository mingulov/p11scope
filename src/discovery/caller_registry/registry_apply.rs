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
                if let Some(id) = self.records.module_id(&module)
                    && let Some(edge) = self.records.edge_mut(caller, id)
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
                self.coverage.records_lost();
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
                    if let Some(state) = edge.semantics.as_mut() {
                        state.invalidate();
                    }
                    // Lost call records make every counted column a
                    // lower bound: a counted zero is no longer a fact.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.generic_loss();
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
                self.coverage.records_lost();
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
                    // A failed or skipped count re-read leaves every
                    // counted column a lower bound: observed counts
                    // stand, quiet claims do not.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.generic_loss();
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
                self.coverage.counts_lost();
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
                    // The capture scope went unproven: bound-pair growth
                    // stages nothing more (pending first-sight installs
                    // still land, now lossy), so every counted column
                    // is a lower bound. Observed counts stand; the
                    // lifecycle/custody gap discloses the cause.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.generic_loss();
                    }
                }
            }
            Mutation::NoteCountedPidExit => {
                // Sticky for the capture like `NoteCountedLoss`, with
                // the exit-only cause: honored only when no generic
                // loss of any kind came before (a later one still
                // clears it).
                self.coverage.counted_process_exited();
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
                    // The PID target exited cleanly: the count ran
                    // until the exit and is a lower bound. An edge
                    // already lossy keeps its earlier cause; a fresh
                    // edge names the exit.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.loss_by_clean_exit();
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
                if let Some(id) = self.records.module_id(&module) {
                    self.coverage.pair_changed(caller, id);
                }
            }
            Mutation::NoteBoundWitness {
                caller,
                modules,
                first_ns,
            } => self.apply_bound_witness(caller, &modules, first_ns),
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
                [] => self.witness.note_unresolved(),
                shared => self.apply_shared_endpoint(shared, reason.text()),
            },
            Mutation::NoteLaterUnidentifiedCalls {
                module,
                cookie,
                calls,
            } => self.apply_later_unidentified_calls(&module, cookie, calls),
            Mutation::NoteUnresolvedWitness => self.witness.note_unresolved(),
            Mutation::NoteUseBeforeAdmission {
                caller,
                module,
                reason,
            } => {
                // A key no module holds names no edge (`Some(None)`).
                let module = module.map(|key| self.records.module_id(&key));
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_of_mut(caller) {
                    let id = &edge.module;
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
            Mutation::NoteWitnessCensus { census } => self.intake.publish_census(census),
            Mutation::NoteCoverage {
                caller,
                module,
                note,
            } => self.apply_coverage(caller, &module, note),
            Mutation::NotePendingCount {
                pending_id,
                caller,
                pid,
                modules,
                count,
                first_ns,
                last_ns,
                since_ns,
                base,
            } => self.apply_pending_count(
                pending_id,
                (caller, pid),
                &modules,
                count,
                first_ns,
                last_ns,
                since_ns,
                base,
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
            Mutation::NoteMappedBeforeProbes { caller, module } => {
                if let Some(edge) = self
                    .module_id_for(&module)
                    .and_then(|module| self.records.edge_mut(caller, module))
                {
                    edge.mapped_before_probes = true;
                }
            }
            Mutation::NoteNotMappedAt {
                caller,
                module,
                at_ns,
            } => {
                // A scan of the pass that saw the mapping is no scan before it.
                if let Some(edge) = self
                    .module_id_for(&module)
                    .and_then(|module| self.records.edge_mut(caller, module))
                    && at_ns < edge.mapping_first_seen_ns
                {
                    edge.not_mapped_ns = edge.not_mapped_ns.max(Some(at_ns));
                }
            }
            Mutation::NoteCountedUntil {
                caller,
                module,
                until_ns,
            } => {
                if let Some(edge) = self
                    .module_id_for(&module)
                    .and_then(|module| self.records.edge_mut(caller, module))
                {
                    edge.coverage.counted_until_ns = Some(until_ns);
                }
            }
            Mutation::NotePairsUncounted { reason, at_ns } => {
                let mut demoted = 0usize;
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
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
                if self.coverage.end_watches(at_ns) {
                    #[cfg(test)]
                    self.note_registry_visits(self.records.edge_count());
                    for edge in self.records.edges_mut() {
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
                self.coverage.health_regressed(restart);
                let mut demoted = 0usize;
                #[cfg(test)]
                self.note_registry_visits(self.records.edge_count());
                for edge in self.records.edges_mut() {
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
                self.note_registry_visits(self.records.edges_of(caller).count());
                for edge in self.records.edges_of_mut(caller) {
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
                self.gap_log.classify(&gap, class);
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
                let module = self.records.module_id(&key);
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
            self.retired.note_late_mapping();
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
        if let Err(refusal) = self.records.admit_caller(caller) {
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
        if matches!(info.key, ModuleKey::Unidentified { .. }) {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: self.records.module_id(&info.key),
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
        let module = match self.records.module_id(&info.key) {
            Some(id) => {
                let record = self.records.module_mut(id).expect("indexed module");
                record.paths.insert(info.path.clone());
                // Admission follows the attach set's authoritative verdict
                // (I2): a module the run's attach set admits after a first
                // refusal reads admitted, with the change kept as history
                // and a gap — an instrumented module never reads refused.
                self.follow_admission(id, caller, pid, &info, at_ns);
                id
            }
            None => match self.records.admit_module(&info) {
                Ok(id) => id,
                Err(refusal) => {
                    let (subject, reason) = if refusal.resource == "modules" {
                        (
                            "module capacity exhausted",
                            format!(
                                "the registry retains at most {} modules (requested module {}); the mapping was dropped",
                                refusal.limit, refusal.requested,
                            ),
                        )
                    } else {
                        (
                            "endpoint budget exhausted",
                            format!(
                                "the registry retains at most {} attach endpoints (requested {}); the mapping was dropped",
                                refusal.limit, refusal.requested,
                            ),
                        )
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: subject.into(),
                        reason,
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
            },
        };
        match self.records.edge_mut(caller, module) {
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
                if let Err(refusal) = self.records.admit_edge(caller, module, evidence, at_ns) {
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
                self.note_edge_mapping_insert(module, MappingState::Mapped);
            }
        }
        // A reload returns the module to mapped; the unload history stays.
        if let Some(record) = self.records.module_mut(module) {
            record.lifecycle = ModuleLifecycle::Mapped;
        }
        self.apply_double_load(caller, module, pid, info.double_loaded);
    }
}
