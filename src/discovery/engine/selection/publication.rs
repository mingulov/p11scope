//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/selection.rs

use super::*;

/// The shared file-backed lowering behind export records and supported
/// `C_GetInterface` results (Package F): a selection record carries no
/// symbol ID — the transport binds it to a capture-local hook instead —
/// so its caller passes that hook as `gi_hook`. Selection results lower
/// exactly like list elements, except their interface stays unlinked: a
/// selection result has no list position, so none may widen into linkage.
pub(in crate::discovery::engine) fn lower_publication_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
    gi_hook: Option<(&str, HookAbi)>,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if !valid_discovery_record(record) {
        return Err("malformed discovery record reached export lowering".into());
    }
    let Some(expected_abi) = export_abi(record.kind) else {
        return Err("non-export discovery record reached export lowering".into());
    };
    let (_hook_name, abi) = match record.kind {
        DISCOVERY_KIND_INTERFACE_RETURN => {
            gi_hook.ok_or("selection record reached export lowering without its bound hook")?
        }
        _ => {
            if gi_hook.is_some() {
                return Err("export record reached export lowering with a selection hook".into());
            }
            let Some(resolved) = hooks.by_id(record.symbol_id) else {
                return Err("export record names an unknown private hook ID".into());
            };
            resolved
        }
    };
    if abi != expected_abi {
        return Err("export record kind disagrees with its private hook ABI".into());
    }
    if !matches!(maps.resolve(record.table_ptr), Resolved::File { permissions, inode, path: MappedPath::Usable(_), .. } if inode != 0 && permissions[0] == b'r')
    {
        return Ok(None);
    }
    match lower_heap_publication_record(view, maps, hooks, record, &[], budget, gi_hook)? {
        HeapLowerOutcome::Admitted(mut module, header_available) => {
            if record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                && record.name_class == DISCOVERY_NAME_EXACT_STANDARD
                && record.usable_n > 0
            {
                module.interfaces[0].table = Some(0);
            }
            Ok(Some((module, header_available)))
        }
        HeapLowerOutcome::Refused(_) | HeapLowerOutcome::Unowned(..) => Ok(None),
    }
}

pub(in crate::discovery::engine) fn publication_module(
    view: &ProcessView,
    record: &DiscoveryRecord,
    hook_name: &str,
    key: ObjectKey,
    path: String,
    mut table: ScannedTable,
) -> ScannedModule {
    // The return is an observation fact even when an opaque interface does
    // not prove a standard ordinal layout. Naming is scored separately.
    table.live_return = true;
    table.manifest_supported = false;
    // The getter decides how long the table is, not its version field: what
    // `C_GetFunctionList` returns is a `CK_FUNCTION_LIST`, 68 functions, in
    // every PKCS#11 version. A longer one comes only through an interface.
    // SoftHSM 2.7 labels its 68 functions "3.2".
    if record.kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN {
        table.extension_impossible = true;
    }
    let interfaces = match record.kind {
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN => {
            vec![ScannedInterface {
                index: if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
                    0
                } else {
                    usize::from(record.interface_index)
                },
                name_class: name_class(record.name_class),
                name_lossy: None,
                name_private: None,
                flags: record.interface_flags,
                // Opaque source context limits naming without conferring
                // standard linkage or a selection enumeration position.
                table: (record.name_class != DISCOVERY_NAME_EXACT_STANDARD).then_some(0),
            }]
        }
        _ => Vec::new(),
    };
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path,
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![hook_name.to_string()],
        tables: vec![table],
        interfaces,
    }
}

pub(in crate::discovery::engine) fn little_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("a two-byte ELF field"))
}

pub(in crate::discovery::engine) fn commit_cleaned_candidate_identity(
    candidate: &mut LiveCandidate,
    pinned: PinnedObjects,
    modules: Vec<ReconciledModule>,
    stale_views: &BTreeSet<ProcessViewId>,
) {
    candidate.pinned = pinned;
    candidate.modules = modules;
    // No release_view_id here: candidate.views is scratch; the live views stay retained by the engine.
    candidate.views.retain(|view| !stale_views.contains(view));
    let module_objects: BTreeSet<_> = candidate
        .plan
        .modules
        .iter()
        .map(|module| module.object)
        .collect();
    candidate.corroboration.retain(|(objects, _)| {
        !objects.is_empty()
            && objects.iter().all(|object| {
                module_objects.contains(object) && candidate.pinned.summary(*object).is_some()
            })
    });
    candidate.manifest_fallbacks.retain(|fallback| {
        candidate.pinned.summary(fallback.replacement).is_some()
            && fallback_proof_in_plan(&fallback.proof, &candidate.plan)
    });
}

impl Engine {
    pub(in crate::discovery::engine) fn start_publication_snapshot(
        &self,
    ) -> StartPublicationSnapshot {
        StartPublicationSnapshot {
            plan: self.publish.plan().clone(),
            pinned: self.publish.pinned().clone(),
            discovery: self.publish.discovery().clone(),
            modules: self.publish.modules().to_vec(),
            corroboration: self.publish.scan_counters().corroboration.clone(),
            manifest_fallbacks: self.publish.scan_counters().manifest_fallbacks.clone(),
            views: self
                .view_table
                .views()
                .iter()
                .map(ProcessView::id)
                .collect(),
            next_selection_binding_id: self.selection.next_selection_binding_id,
            selection_bindings: self.selection.selection_bindings.clone(),
            selection_claims: self.selection.selection_claims.clone(),
            selection_tables: self.selection.selection_tables.clone(),
        }
    }

    pub(in crate::discovery::engine) fn begin_start_capture_attempt(
        &mut self,
    ) -> Result<StartPublicationSnapshot> {
        self.publish.begin_start()?;
        let snapshot = self.start_publication_snapshot();
        if let Err(error) = self.publish_current_capture_facts() {
            self.publish.void_start();
            return Err(error);
        }
        self.selection.next_selection_binding_id = Some(1);
        self.selection.selection_bindings.clear();
        self.selection.selection_claims.clear();
        self.selection.selection_tables.clear();
        Ok(snapshot)
    }

    /// Puts back the publication the failed start attempt was built on. It has
    /// to be infallible: a post-link fallible rebuild here would speak over the
    /// original failure with an error about restoring from it.
    pub(in crate::discovery::engine) fn restore_start_publication(
        &mut self,
        snapshot: StartPublicationSnapshot,
    ) {
        let retained_views: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let removed_views: BTreeSet<_> = snapshot
            .views
            .difference(&retained_views)
            .copied()
            .collect();
        let mut pinned = snapshot.pinned;
        // Same keep rule as scoped release: objects referenced by
        // retained riding modules (including claimless carried ones)
        // must survive the removed views' retirement, or a pin the
        // rollback shares with a carried view would be purged and the
        // restored publication would lose its carried module and slot.
        let keep: BTreeSet<_> = snapshot
            .modules
            .iter()
            .filter(|module| !removed_views.contains(&module.scanned.view))
            .flat_map(|module| module.required_objects())
            .filter(|id| pinned.summary(*id).is_some())
            .collect();
        for view in &removed_views {
            // Publication restore syncs pins to surviving views; the
            // removed views are already untracked, so the prover always
            // grants management removal (re-admit re-proves).
            let proof = self
                .retirement_proof_for(*view)
                .unwrap_or(RetirementProof::OperatorRemoval);
            pinned.retire_view_except_proven(*view, proof, &keep);
        }
        pinned.debug_assert_keep_respected(&keep);
        let modules: Vec<_> = snapshot
            .modules
            .into_iter()
            .filter(|module| !removed_views.contains(&module.scanned.view))
            .collect();
        let mut plan = snapshot.plan;
        // Normal active cleanup still applies: an endpoint whose exact pinned
        // identity left with its process view stops accepting probes, and its
        // already-accepted aggregate cell stays exactly as it was.
        plan.retire_unpinned_targets(&pinned, plan.slots.len());
        self.publish.fold_skips_into(&mut plan);
        self.publish.restore(CommittedState {
            plan,
            pinned,
            modules,
            corroboration: snapshot.corroboration,
            manifest_fallbacks: snapshot.manifest_fallbacks,
        });
        self.refresh_held_view_ids();
        self.selection.next_selection_binding_id = snapshot.next_selection_binding_id;
        self.selection.selection_bindings = snapshot.selection_bindings;
        self.selection.selection_claims = snapshot.selection_claims;
        self.selection
            .selection_claims
            .retain(|claim, _| !removed_views.contains(&claim.view));
        self.selection.selection_tables = snapshot.selection_tables;
        self.selection
            .selection_tables
            .retain(|table, _| !removed_views.contains(&table.view));
        if removed_views.is_empty() {
            self.publish.restore_evidence(snapshot.discovery);
        } else if self.publish.has_no_history() {
            let (discovery, pin_gaps) = discovery_evidence(
                self.publish.plan(),
                self.publish.pinned(),
                self.publish.scan_counters(),
                self.prearm_watch.watches(),
                self.learn.notes(),
            );
            self.publish.restore_evidence(discovery);
            self.publish.file_committed_pin_gaps(pin_gaps);
        } else {
            self.project_capture_facts();
        }
    }

    /// Drops the pins, modules, proofs, and live endpoints that a lost process
    /// generation, or a newcomer left unpublished, owned. Infallible on
    /// purpose: it runs after link mutation.
    pub(in crate::discovery::engine) fn retire_stale_candidate_sources(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: &mut LiveCandidate,
        stale_views: &BTreeSet<ProcessViewId>,
        outcome: &mut ApplyOutcome,
    ) {
        // A binding belongs to one process view even when its physical target is
        // shared with another view. Retire the binding itself before dropping
        // this view's claims so delayed records cannot reuse its capture-local
        // ID while the surviving owner keeps the shared slot attached.
        for binding in self.selection.selection_bindings.values_mut() {
            if stale_views.contains(&binding.view) {
                binding.retired = true;
                binding.coverage.retire();
            }
        }
        // Carried coverage survives stale retirement: ids that stay
        // resolvable without ownership claims anywhere were carried by an
        // earlier candidate for still-attached objects, so dropping them
        // here would undo the carry on the very next apply. Claimed or
        // fully dropped sources still retire (U-07's unpublished
        // newcomers are claimed, so they still drop).
        let carried = candidate.pinned.carried_ids();
        let mut cleaned_pins = candidate.pinned.clone();
        for view in stale_views {
            self.retire_view_or_keep_with_gap(&mut cleaned_pins, *view, &carried);
        }
        let cleaned_modules: Vec<_> = candidate
            .modules
            .iter()
            .filter(|module| {
                !stale_views.contains(&module.scanned.view) || carried.contains(&module.object)
            })
            .cloned()
            .collect();
        let prior_selection_keys: BTreeSet<_> =
            selection_tables_from_claims(&candidate.selection_claims)
                .values()
                .flat_map(|table| table.targets.iter())
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
        candidate
            .selection_claims
            .retain(|claim, _| !stale_views.contains(&claim.view));
        candidate
            .selection_tables
            .retain(|table, _| !stale_views.contains(&table.view));
        let surviving_selection_keys: BTreeSet<_> =
            selection_tables_from_claims(&candidate.selection_claims)
                .values()
                .flat_map(|table| table.targets.iter())
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
        let broad_admit = self.selection.broad_admit;
        let inventory_plan = self.publish.plan().rebuild_from_sources_broad(
            &cleaned_modules,
            self.inputs.manifests(),
            &cleaned_pins,
            broad_admit,
        );
        let inventory_keys: BTreeSet<_> = inventory_plan
            .slots
            .iter()
            .map(|slot| plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            })
            .collect();
        let orphaned_selection_keys: BTreeSet<_> = prior_selection_keys
            .difference(&surviving_selection_keys)
            .filter(|key| !inventory_keys.contains(key))
            .copied()
            .collect();
        let orphaned_selection: Vec<_> = candidate
            .plan
            .slots
            .iter()
            .filter(|slot| {
                orphaned_selection_keys.contains(&plan::AttachKey {
                    object: slot.object,
                    file_offset: slot.file_offset,
                }) && candidate.plan.is_active(slot.index)
            })
            .cloned()
            .collect();
        if !orphaned_selection.is_empty() {
            let detach_orphaned_start = crate::attach::monotonic_ns();
            let detach_orphaned_outcome = session.detach_slots(&orphaned_selection);
            self.sync_physical_gap(session);
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "detach_orphaned_selection",
                detach_orphaned_start,
                crate::attach::monotonic_ns(),
            );
            match detach_orphaned_outcome {
                Ok(report) => {
                    let owners = candidate_timing_owners(candidate);
                    self.apply_group_rebuild(
                        &mut candidate.plan,
                        &owners,
                        &candidate.pinned,
                        report,
                        &mut *outcome,
                    );
                }
                Err(_) => {
                    self.mark_partial(
                        "live discovery detach",
                        "stale selection claims lost their final owner but one link detach failed",
                    );
                }
            }
        }
        for slot in orphaned_selection {
            candidate.plan.deactivate(slot.index);
        }
        let retired = candidate
            .plan
            .retire_unpinned_targets(&cleaned_pins, self.publish.plan().slots.len());
        let detach_retired_start = crate::attach::monotonic_ns();
        let detach_retired_outcome = session.detach_slots(&retired);
        self.sync_physical_gap(session);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_retired",
            detach_retired_start,
            crate::attach::monotonic_ns(),
        );
        match detach_retired_outcome {
            Ok(report) => {
                let owners = candidate_timing_owners(candidate);
                self.apply_group_rebuild(
                    &mut candidate.plan,
                    &owners,
                    &candidate.pinned,
                    report,
                    &mut *outcome,
                );
            }
            Err(_) => {
                self.mark_partial(
                    "live discovery detach",
                    "generation loss cleanup had a one-shot detach failure",
                );
            }
        }
        commit_cleaned_candidate_identity(candidate, cleaned_pins, cleaned_modules, stale_views);
    }

    /// Pins one lowered publication module through the single
    /// `acquire()`: the shared pin half of every lowered-module apply.
    // `hook_ts_ns` feeds the test-only validation probe below.
    #[allow(unused_variables)]
    pub(in crate::discovery::engine) fn pin_lowered_module(
        &mut self,
        lowered: &ScannedModule,
        position: usize,
        hook_ts_ns: u64,
    ) -> Result<(PinnedObjects, Vec<Skipped>)> {
        let view = &self.view_table.views()[position];
        let pin_start = crate::attach::monotonic_ns();
        let pinned = pin_scanned_view_objects_with_table(
            view,
            std::slice::from_ref(lowered),
            &mut self.budget,
            None,
            self.handles.filer(),
            DeferredReason::Live,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_lowered_module",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        pinned.map_err(anyhow::Error::msg)
    }

    /// Pins, merges and applies one lowered publication module — the
    /// shared tail of export-record and selection-result lowering, so
    /// equivalent factory forms admit through one ownership-validation
    /// path and one causal-timing observation. A budget wait defers the
    /// record whole instead of applying partial pins.
    pub(in crate::discovery::engine) fn apply_lowered_module(
        &mut self,
        lowered: ScannedModule,
        position: usize,
        hook_ts_ns: u64,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        if self.graph.finishing() {
            self.mark_partial(
                "live export discovery",
                "a publication lowered after the terminal stop was not admitted; its objects were not pinned",
            );
            return Ok(DiscoveryRecordOutcome::applied(false, false));
        }
        let (pins, pin_skips) = self
            .pin_lowered_module(&lowered, position, hook_ts_ns)
            .map_err(|error| {
                classify_loader_step_error(
                    LoaderStep::Pin,
                    LoaderHelper::PinRevalidate,
                    format!("{error:#}"),
                )
            })?;
        if pins_waited_for_handles_budget(&pin_skips) {
            return Ok(DiscoveryRecordOutcome::HandlesDeferred);
        }
        self.apply_pinned_lowered_module(
            lowered,
            pins,
            pin_skips,
            position,
            hook_ts_ns,
            session,
            additions_allowed,
            pending_views,
        )
    }

    /// Whether a full rebuild and apply for a published table would leave the
    /// capture as it is. Beside the committed rows and pins, that needs every
    /// hook of the plan in place and nothing that an apply would find out:
    /// a process or loader context that changed, a carried row that would go,
    /// or work that an earlier apply left.
    pub(in crate::discovery::engine) fn record_brings_nothing(
        &mut self,
        rows: &[ScannedModule],
        pins: &PinnedObjects,
        session: &dyn EngineSession,
    ) -> bool {
        if self.carried_rows_would_drop() {
            return false;
        }
        let plan = self.publish.plan();
        let views = rows
            .iter()
            .map(|row| row.view)
            .filter(|view| Self::is_process_generation_view(*view))
            .collect();
        let found = candidate_admission(
            self.view_table.views(),
            &[],
            &views,
            &self.loader_registry,
            pins,
            self.publish.pinned(),
            true,
        );
        self.publish.already_holds(rows, pins)
            && !self.newcomer.full_candidate_forced()
            && !self.retire.barrier_pending()
            && self.retire.no_proven_removals()
            && self.retire.queued().is_empty()
            && self.retire.rejected_keys().is_empty()
            && self.publish.capture_facts().staged.is_none()
            && found.stale_views.is_empty()
            && found.missing_contexts.is_empty()
            && found.newly_rejected_keys.is_empty()
            && plan
                .slots
                .iter()
                .all(|slot| !plan.is_active(slot.index) || session.has_slot_link(slot.index))
    }

    /// Merges and applies one lowered publication module whose pins are
    /// already held: the apply half of [`Engine::apply_lowered_module`],
    /// shared by the single-pin callers (after their wait check) and by
    /// the unowned-publication loop (after its acquire-all phase, which
    /// owns the terminal-stop check for its targets).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn apply_pinned_lowered_module(
        &mut self,
        lowered: ScannedModule,
        pins: PinnedObjects,
        pin_skips: Vec<Skipped>,
        position: usize,
        hook_ts_ns: u64,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        let mut candidate_pins = self.publish.pinned().clone();
        let mut skipped = pin_skips;
        skipped.extend(candidate_pins.absorb(pins));
        let mut raw_modules: Vec<_> = self
            .publish
            .modules()
            .iter()
            .map(|module| module.scanned.clone())
            .collect();
        let observed_module = lowered.clone();
        self.note_scan_observed(
            lowered.view,
            self.view_table.views()[position].view_admission(),
            std::slice::from_ref(&lowered),
        );
        self.merge_tables_marked(&mut raw_modules, lowered);
        if skipped.is_empty() && self.record_brings_nothing(&raw_modules, &candidate_pins, session)
        {
            // Known code called again: only the time of the call is news.
            let observed = candidate_pins
                .id_for_scanned(&observed_module, observed_module.key, &observed_module.path)
                .and_then(|object| candidate_pins.owned_timing_key(object))
                .into_iter()
                .collect();
            self.observe_causal_timing(&observed, hook_ts_ns);
            return Ok(DiscoveryRecordOutcome::applied(false, true));
        }
        // The observed view is this rebuild's fresh view; committed
        // carried views ride through it. The choke authorizes the former
        // and denies the latter (spec §3). No normalize runs here: the
        // rebuild snapshots its riding carriers itself.
        let observed_view = self.view_table.views()[position].id();
        let fresh = BTreeSet::from([observed_view]);
        let others_ended = self.others_ended(observed_view);
        let mut candidate = match self.live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            &others_ended,
            &fresh,
            &BTreeSet::new(),
            None,
        ) {
            Ok(candidate) => candidate,
            Err(error) => {
                return Err(classify_loader_step_error(
                    LoaderStep::Candidate,
                    LoaderHelper::CandidateBuild,
                    format!("{error:#}"),
                ));
            }
        };
        candidate
            .views
            .insert(self.view_table.views()[position].id());
        let observed = candidate_timing_keys(&candidate, std::slice::from_ref(&observed_module));
        self.observe_causal_timing(&observed, hook_ts_ns);
        let brought = candidate.brings_hooks();
        let waited = self.publish.hooks_are_held_back();
        let outcome =
            match self.apply_candidate_for(session, candidate, additions_allowed, observed_view) {
                Ok(outcome) => outcome,
                Err(error) => {
                    return Err(classify_loader_step_error(
                        LoaderStep::Apply,
                        LoaderHelper::CandidateApply,
                        format!("{error:#}"),
                    ));
                }
            };
        self.record_apply_timing(&outcome);
        if !waited && !self.publish.hooks_are_held_back() {
            self.record_reported_timing(&outcome, &observed, hook_ts_ns);
        }
        self.name_put_off_report(&outcome, brought, observed_view);
        self.queue_apply_outcome(&outcome, pending_views);
        Ok(DiscoveryRecordOutcome::applied(
            outcome.changed,
            outcome.required_complete(),
        ))
    }
}
