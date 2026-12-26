//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/snapshot.rs

use super::*;

impl Presentation {
    /// Capture the coordinator's published state into an immutable
    /// snapshot, with the per-pass activity signal ("rose since
    /// previous pass"). JSON, the event stream, and the pager read this.
    pub(crate) fn capture<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
    ) -> Self {
        Self::try_capture(coordinator, scope_label, started_ns, ended_ns, passes)
            .expect("capture requires a completed registry publication")
    }

    pub(crate) fn try_capture<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
    ) -> Result<Self, JointPublicationPending> {
        Self::capture_inner(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            ActivityBasis::PerPass,
        )
    }

    /// Capture for the dashboard display: as [`Self::capture`], but the
    /// activity label answers window recency (last-seen within
    /// `window_ns` of the frame's `now_ns`) instead of the pass rise.
    /// Production passes [`DASHBOARD_ACTIVITY_WINDOW_NS`].
    pub(crate) fn capture_dashboard<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        now_ns: u64,
        window_ns: u64,
    ) -> Self {
        Self::try_capture_dashboard(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            now_ns,
            window_ns,
        )
        .expect("dashboard capture requires a completed registry publication")
    }

    pub(crate) fn try_capture_dashboard<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        now_ns: u64,
        window_ns: u64,
    ) -> Result<Self, JointPublicationPending> {
        Self::capture_inner(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            ActivityBasis::Recency { now_ns, window_ns },
        )
    }

    pub(in crate::inventory_present) fn capture_inner<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        basis: ActivityBasis,
    ) -> Result<Self, JointPublicationPending> {
        if coordinator.publication_pending() {
            return Err(JointPublicationPending);
        }
        let registry = coordinator.registry();
        let mut caller_ids: Vec<CallerId> = coordinator
            .adapter()
            .records()
            .map(|record| record.id)
            .collect();
        caller_ids.sort();
        let mut callers = Vec::with_capacity(caller_ids.len());
        for id in &caller_ids {
            let record = coordinator
                .adapter()
                .record(*id)
                .expect("captured callers are adapter records");
            callers.push(CallerView {
                id: *id,
                pid: record.pid,
                start_time: record.start_time,
                incarnation: record.incarnation,
                exe: record.shown_exe().cloned(),
                app_hint: record.app_hint.clone(),
                launched_by: record.launched_by.clone(),
                launcher_gap: record.launcher_gap.clone(),
                launched_by_origin: record.launched_by_origin,
                launched_by_unit: record.launched_by_unit.clone(),
                exec_observed: record.exec_observed && record.shown_exe().is_some(),
                authority: record.authority,
                lifecycle: record.lifecycle,
                lifecycle_reason: record.lifecycle_reason.clone(),
                first_seen_ns: record.first_seen_ns,
                last_seen_ns: record.last_seen_ns,
                retired: record.retired,
            });
        }
        let mut module_ids: Vec<ModuleId> = registry.modules().map(|module| module.id).collect();
        module_ids.sort();
        // Keymeta Task 7 (spec §17.5): the INFO drain's join
        // projection — per-module provider facts plus the run-wide
        // token/mechanism rows and gaps.
        let (provider_infos, provider_observations) = coordinator.provider_info_snapshot();
        let mut modules = Vec::with_capacity(module_ids.len());
        for id in &module_ids {
            let record = registry
                .module(*id)
                .expect("captured modules are registry records");
            let (device_major, device_minor, inode, sha256) = match &record.key {
                crate::discovery::caller_registry::ModuleKey::Physical {
                    dev_major,
                    dev_minor,
                    ino,
                    sha256,
                } => (*dev_major, *dev_minor, *ino, sha256.clone()),
                crate::discovery::caller_registry::ModuleKey::Unidentified { .. } => {
                    (0, 0, 0, None)
                }
            };
            modules.push(ModuleView {
                id: *id,
                paths: record.paths.iter().cloned().collect(),
                device_major,
                device_minor,
                inode,
                sha256,
                build_id: record.build_id.clone(),
                identity_source: record.identity_source.clone(),
                admission: record.admission,
                admission_class: record.admission_class.clone(),
                admission_endpoints: record.admission_endpoints,
                admission_reasons: record.admission_reasons.clone(),
                admission_history: record.admission_history.clone(),
                hooks: coordinator.module_hooks_at_stop(*id),
                lifecycle: record.lifecycle,
                unloaded_observed: record.unloaded_observed,
                unbound_use: record.unbound_use.clone(),
                departed_use: record.departed_use.clone(),
                init: ModuleInitView::capture(registry, *id),
                provider_info: provider_infos.get(id).cloned(),
            });
        }
        let mut edge_keys: Vec<(CallerId, ModuleId)> = registry
            .edges()
            .map(|edge| (edge.caller, edge.module))
            .collect();
        edge_keys.sort();
        // Edges whose per-edge feed never materialized but whose instance
        // children hold mechanism/operation claims: their label must not
        // deny the observed feed (see semantics_view).
        let claimed_children: std::collections::BTreeSet<(CallerId, ModuleId)> = registry
            .instance_semantic_edges()
            .filter(|row| {
                row.semantics
                    .as_ref()
                    .is_some_and(EdgeSemantics::has_claims)
            })
            .map(|row| (row.caller, row.module))
            .collect();
        let mut edges = Vec::with_capacity(edge_keys.len());
        let mut probe_times = crate::discovery::engine::inventory_coordinator::ProbeTimes::read();
        for (caller_id, module_id) in &edge_keys {
            let edge = registry
                .edge(*caller_id, *module_id)
                .expect("captured edges are registry records");
            let caller_record = coordinator
                .adapter()
                .record(*caller_id)
                .expect("every captured edge caller resolves in the adapter");
            let module_record = registry
                .module(*module_id)
                .expect("every captured edge module resolves in the registry");
            // The presented coverage overlays a pending first-use row as
            // unknown; every consumer reads through it.
            let coverage = coordinator.presented_coverage(edge);
            // Activity comes only from counted coverage: the pass rise
            // (the signal), or window recency (the dashboard display).
            let counted = matches!(coverage, UseCoverage::Counted { .. });
            let active = counted
                && match basis {
                    ActivityBasis::PerPass => registry.entry_rose_this_pass(edge),
                    ActivityBasis::Recency { now_ns, window_ns } => {
                        registry.entry_recent_within(edge, now_ns, window_ns)
                    }
                };
            let semantics = semantics_view(
                edge.semantics.as_ref(),
                claimed_children.contains(&(*caller_id, *module_id)),
            );
            let op_active = edge
                .semantics
                .as_ref()
                .is_some_and(EdgeSemantics::has_live_operations);
            edges.push(EdgeView {
                caller: *caller_id,
                module: *module_id,
                mapping: edge.mapping,
                mapping_reason: edge.mapping_reason.clone(),
                mapping_evidence: edge.mapping_evidence,
                mapping_first_seen_ns: edge.mapping_first_seen_ns,
                mapping_last_seen_ns: edge.mapping_last_seen_ns,
                mapping_interruptions: edge.mapping_interruptions,
                entry_count: edge.entry_count,
                entry_saturated: edge.entry_saturated,
                entry_first_seen_ns: edge.entry_first_seen_ns,
                entry_last_seen_ns: edge.entry_last_seen_ns,
                entry_in_flight: edge.entry_in_flight,
                entry_observation: registry.entry_observation_for(edge, &coverage).label(),
                presence: Presence::for_edge(caller_record, module_record, edge.mapping),
                capture: Capture::for_edge(caller_record, module_record, edge.mapping, &coverage),
                activity: Activity::for_edge(
                    edge.mapping,
                    edge.entry_in_flight,
                    active,
                    op_active,
                    &coverage,
                ),
                earlier_calls: coordinator.earlier_calls(edge, &coverage, &mut probe_times),
                counted_until_ns: registry
                    .counted_until_ns(edge)
                    .filter(|_| counted && coordinator.counting_ended_ns().is_some()),
                coverage,
                semantics,
            });
        }
        let instances: Vec<InstanceView> = registry
            .instances()
            .map(|r| InstanceView {
                id: r.id,
                caller: r.caller,
                module: r.module,
                state: r.state,
                reason: r.reason.map(|reason| reason.label()),
                first_seen_ns: r.first_seen_ns,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();
        let semantic_edges: Vec<InstanceSemanticView> = registry
            .instance_semantic_edges()
            .map(|r| {
                let mut semantics = semantics_view(r.semantics.as_ref(), false);
                if r.semantics.is_none() {
                    semantics.label = crate::discovery::caller_registry::instance_semantic_label(
                        None,
                        r.api_returns,
                    );
                }
                let mut reasons: Vec<_> = r.reasons.iter().map(|reason| reason.label()).collect();
                reasons.sort_unstable();
                reasons.dedup();
                InstanceSemanticView {
                    instance: r.id,
                    caller: r.caller,
                    module: r.module,
                    api_returns: r.api_returns,
                    saturated: r.saturated,
                    historical_only_returns: r.historical_only_returns,
                    semantics,
                    lossy: r.lossy,
                    reasons,
                }
            })
            .collect();
        let mut gaps: Vec<GapView> = Vec::new();
        let mut notes: Vec<NoteView> = Vec::new();
        for ((gap, &repeats), &class) in registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats())
            .zip(registry.gap_classes())
        {
            if gap.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON
                && coordinator.hint_was_seen(&gap.subject)
            {
                continue;
            }
            match class {
                crate::discovery::caller_registry::GapClass::Loss => {
                    // Repeated-noise families project to their finite
                    // public reason here, so text, JSON and the dashboard
                    // agree; every record keeps its row, attribution and
                    // repeats — folding renames rows, never drops them.
                    let reason = fold_scan_ceiling_reason(&gap.reason)
                        .map(str::to_string)
                        .unwrap_or_else(|| gap.reason.clone());
                    gaps.push(GapView {
                        caller: gap.caller,
                        module: gap.module,
                        pid: gap.pid,
                        subject: gap.subject.clone(),
                        reason,
                        budget: gap.budget,
                        repeats,
                    });
                }
                crate::discovery::caller_registry::GapClass::Note(kind) => {
                    notes.push(NoteView {
                        kind,
                        caller: gap.caller,
                        module: gap.module,
                        pid: gap.pid,
                        subject: gap.subject.clone(),
                        reason: gap.reason.clone(),
                        repeats,
                    });
                }
                crate::discovery::caller_registry::GapClass::Cleared => {}
            }
        }
        let object_observations = coordinator.registry().joint_observations(passes);
        if let Some(gap) = silent_bootstrap_gap(&object_observations, semantic_edges.len(), &gaps) {
            gaps.push(gap);
        }
        // A run stopped before its scans converged names the live
        // in-progress state; per-pass in-progress gaps never accumulate,
        // so this is the only terminal in-progress row, and a converged
        // run shows none.
        if let Some(gap) = coordinator.live_scan_progress_gap() {
            gaps.push(gap);
        }
        // Unfinished work the snapshot resume history could not admit
        // is named with its count (run-wide, protected in concise text).
        if let Some(gap) = coordinator.live_scan_history_gap() {
            gaps.push(gap);
        }
        // Membership walks cut short while decode cursors resumed record
        // no per-pass row; the run counts them until a complete walk.
        if let Some(gap) = coordinator.live_walk_incomplete_gap() {
            gaps.push(gap);
        }
        let limits = registry.limits();
        let (observed_edges, saturated_edges) = registry.counter_census();
        let dropped_pairs = coordinator.pruned_pair_totals();
        let unbound_summary = registry.unidentified_exe_summary();
        let departed = registry.departed_totals();
        let render_index = PresentationRenderIndex::build(&instances, &semantic_edges);
        let (excluded_modules, unmatched_excludes) = coordinator.excluded_snapshot();
        let module_keys: Vec<(ModuleId, String, (u64, u64), u64)> = modules
            .iter()
            .flat_map(|module| {
                let device = (module.device_major, module.device_minor);
                let paths: Vec<&str> = if module.paths.is_empty() {
                    vec![""]
                } else {
                    module.paths.iter().map(String::as_str).collect()
                };
                paths
                    .into_iter()
                    .map(move |path| (module.id, path.to_string(), device, module.inode))
            })
            .collect();
        let unmatched_modules =
            crate::render::match_module_inputs(coordinator.module_inputs(), &module_keys);
        let unused_module_notes = coordinator.module_summary_notes(&unmatched_modules);
        Ok(Self {
            scope_label: scope_label.to_string(),
            started_ns,
            ended_ns,
            counting_ended_ns: coordinator.counting_ended_ns(),
            counted_until_ns: coordinator.capture_counted_until_ns(),
            passes,
            usage_feed: registry.usage_feed(),
            native_witnesses: registry.witness_census().clone(),
            witness_placement: registry.witness_placement(),
            unbound_images: registry.unidentified_images(),
            unbound_images_saturated: registry.unidentified_images_saturated(),
            identity_unavailable_refused: coordinator.identity_unavailable_refused(),
            identity_budget_exhausted: coordinator.identity_budget_exhausted(),
            unbound_exe_groups: unbound_summary.groups,
            unbound_oldest_pids: unbound_summary.oldest,
            unbound_fold_overflow_images: unbound_summary.overflow_images,
            unbound_fold_overflow_calls: unbound_summary.overflow_calls,
            unbound_pids_dropped: registry.unidentified_pids_dropped(),
            caller_metadata: coordinator.metadata_frame(),
            callers,
            modules,
            edges,
            instances,
            semantic_edges,
            instance_reload_not_excluded: coordinator.reload_disclosure_for_inventory(),
            render_index,
            gaps,
            gaps_suppressed: registry.gaps_suppressed(),
            pending_aggregate_loss: registry.pending_aggregate_loss(),
            hooks_set: coordinator.hooks_set(),
            unclaimed_hooks_waiting: coordinator.unclaimed_hooks_waiting_at_stop(),
            notes,
            notes_suppressed: registry.notes_suppressed(),
            excluded_modules,
            unmatched_excludes,
            unmatched_modules,
            unused_module_notes,
            semantic_capture: crate::inventory_semantics::SemanticCaptureSummary::default(),
            // No Joint evidence reaches the live registry today
            // (live-loop carry): the projection is honestly
            // unavailable at this pass revision, S1 unaffected.
            // Guarded H9 section (N1): retained Joint evidence
            // commits; without it this stays unavailable, exactly as
            // before (production holds no receipts, seals or
            // projections).
            object_observations,
            prearm: coordinator.prearm_rows(),
            budgets: BudgetView {
                callers_limit: limits.max_callers,
                callers_occupied: coordinator.adapter().len(),
                callers_refused: coordinator
                    .adapter()
                    .admit_refused()
                    .saturating_add(registry.callers_refused()),
                callers_retired: coordinator.retired_callers(),
                callers_retired_with_calls: coordinator.retired_with_calls(),
                callers_late_refused: registry.retired_mapping_refusals(),
                modules_limit: limits.max_modules,
                modules_occupied: registry.module_count(),
                modules_refused: registry.modules_refused(),
                edges_limit: limits.max_edges,
                edges_occupied: registry.edge_count(),
                edges_refused: registry.edges_refused(),
                edges_folded: departed.edges,
                edges_folded_entries: departed.entries,
                departed_mech_overflow: departed.mech_overflow,
                departed_identities_dropped: departed.identities_dropped,
                endpoints_limit: limits.max_endpoints,
                endpoints_occupied: registry.endpoints_total(),
                endpoints_refused: registry.endpoints_refused(),
                inventory_endpoints_limit: usize::try_from(
                    coordinator.attach_set().budget().endpoint_limit(),
                )
                .unwrap_or(usize::MAX),
                inventory_endpoints_occupied: coordinator.attach_set().len(),
                inventory_endpoints_refused: coordinator.attach_set().endpoint_refusals(),
                inventory_modules_limit: usize::try_from(
                    coordinator.attach_set().budget().endpoint_limit(),
                )
                .unwrap_or(usize::MAX),
                inventory_modules_occupied: coordinator.attach_set().module_records(),
                inventory_modules_refused: coordinator.attach_set().module_record_refusals(),
                counters_observed: observed_edges,
                counters_saturated: saturated_edges,
                semantic_limit: limits.max_semantic_states,
                semantic_occupied: registry.semantic_occupied(),
                semantic_unknown_edges: registry.semantic_unknown_edges(),
                semantic_refused: registry.semantic_refused(),
                semantic_folded_claims: departed.has_claims,
                instances_limit: registry.instance_limit(),
                instances_occupied: registry.instances().count(),
                instances_refused: registry.instance_refused(),
                instances_folded: departed.instances_folded,
                instance_semantic_occupied: registry.instance_semantic_occupied(),
                instance_semantic_unknown_edges: registry.instance_semantic_unknown_edges(),
                instance_semantic_refused: registry.instance_semantic_refused(),
                instance_negative_limit: registry.instance_negative_limit(),
                instance_negative_occupied: registry.instance_negative_occupied(),
                instance_negative_refused: registry.instance_negative_refused(),
                instance_negative_exhausted: registry.instance_negative_exhausted(),
                instance_semantic_resources: SemanticResourceView {
                    charges: registry.semantic_resource_snapshot(),
                    occupancy: registry.semantic_resource_occupancy(),
                },
                retained_limit: limits.max_gaps,
                retained: registry.gaps().len(),
                retained_suppressed: registry.gaps_suppressed(),
                preadmission: coordinator.preadmission_counters(),
                native_pair_dropped_rows: dropped_pairs.0,
                native_pair_dropped_base: dropped_pairs.1,
                native_pair_prune_overflow: coordinator.pair_prune_overflow(),
                native_pair_fold_memory_overflow: coordinator.pair_fold_memory_overflow(),
                native_exec_prune_overflow: coordinator.exec_prune_overflow(),
            },
            key_operations_requested: coordinator.key_operations_requested(),
            key_sizes_requested: coordinator.key_sizes_requested(),
            provider_info_requested: coordinator.provider_info_requested(),
            manifests_present: coordinator.has_manifests(),
            joint_audit_subjects: {
                let diagnosis = coordinator.joint_audit_subject_diagnosis();
                (!diagnosis.is_empty()).then_some(diagnosis)
            },
            provider_observations: (!provider_observations.is_empty())
                .then_some(provider_observations),
        })
    }

    pub(crate) fn semantic_children(
        &self,
        caller: CallerId,
        module: ModuleId,
    ) -> SemanticChildren<'_> {
        self.render_index
            .children(&self.instances, &self.semantic_edges, caller, module)
    }
}
