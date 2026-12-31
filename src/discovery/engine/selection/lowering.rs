//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/selection.rs

use super::*;

impl Engine {
    /// Lowers a supported `C_GetInterface` result through the shared
    /// export-lowering path (Package F, E08). Runs only after the
    /// selection path attributed the record: the binding supplies the
    /// hook and the exact view, so no PID-only resolution is trusted
    /// here. Decode refusals publish the same explicit omission as the
    /// equivalent list element; the selection tuple is already recorded,
    /// so a refused lowering is complete handling, not an incomplete
    /// record.
    pub(in crate::discovery::engine) fn process_selection_lowering(
        &mut self,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        #[expect(
            clippy::disallowed_fields,
            reason = "a file is found by what a program has mapped"
        )]
        let (binding_view, hook_name, binding_object, binding_owner) = self
            .selection
            .selection_bindings
            .get(&record.binding_id)
            .and_then(|binding| {
                self.inputs
                    .hooks()
                    .by_id(binding.hook_id)
                    .filter(|(_, abi)| *abi == HookAbi::Interface)
                    .map(|(name, _)| {
                        (
                            binding.view,
                            name.to_string(),
                            binding.object,
                            self.publish
                                .pinned()
                                .summary(binding.object)
                                .map(|owner| (owner.key, owner.path.to_string())),
                        )
                    })
            })
            .ok_or_else(|| {
                LoaderStepError::Fatal(ObserverFatal::internal(
                    FatalSite::ProcessSelectionLowering,
                    "selection lowering lost its attributed binding".to_string(),
                ))
            })?;
        let pid = (record.pid_tgid >> 32) as u32;
        let Some(position) = self.view_table.position(binding_view).filter(|&position| {
            let view = &self.view_table.views()[position];
            view.pid() == pid && view.still_the_same()
        }) else {
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            self.mark_live_loss(
                "live interface selection",
                "a selection result had no retained process generation when its table was validated",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        };
        // Selection preparation mirrors export preparation: failures
        // propagate typed to the batch record arm.
        enum SelectionPrep {
            Ready(ScannedModule, bool),
            Unowned(ScannedTable, bool),
            Refused(&'static str),
        }
        let prep: SelectionPrep = {
            let view = &self.view_table.views()[position];
            (|| -> Result<SelectionPrep, LoaderStepError> {
                let maps = Self::read_maps(view, &mut self.budget).map_err(|error| {
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetRead,
                        format!("{error:#}"),
                    )
                })?;
                let index = index_maps_or_refuse(&maps, &mut self.budget).map_err(|error| {
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetParse,
                        error.to_string(),
                    )
                })?;
                let gi_hook = Some((hook_name.as_str(), HookAbi::Interface));
                match lower_publication_record(
                    view,
                    &index,
                    self.inputs.hooks(),
                    record,
                    &mut self.budget,
                    gi_hook,
                ) {
                    Err(error) => Err(classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetParse,
                        error,
                    )),
                    Ok(Some((module, header_available))) => {
                        Ok(SelectionPrep::Ready(module, header_available))
                    }
                    Ok(None) => {
                        match lower_heap_publication_record(
                            view,
                            &index,
                            self.inputs.hooks(),
                            record,
                            self.publish.modules(),
                            &mut self.budget,
                            gi_hook,
                        ) {
                            Err(error) => Err(classify_loader_step_error(
                                LoaderStep::Scan,
                                LoaderHelper::TargetParse,
                                error,
                            )),
                            Ok(HeapLowerOutcome::Admitted(module, header_available)) => {
                                Ok(SelectionPrep::Ready(module, header_available))
                            }
                            Ok(HeapLowerOutcome::Unowned(table, header_available)) => {
                                // Owner-scoped: only the binding owner's
                                // stability proves heap-table attribution.
                                if let Some((key, path)) = binding_owner.clone().filter(|_| {
                                    self.publish
                                        .pinned()
                                        .check_object_unchanged(binding_object)
                                        .unwrap_or(false)
                                }) {
                                    Ok(SelectionPrep::Ready(
                                        publication_module(
                                            view, record, &hook_name, key, path, table,
                                        ),
                                        header_available,
                                    ))
                                } else {
                                    Ok(SelectionPrep::Unowned(table, header_available))
                                }
                            }
                            Ok(HeapLowerOutcome::Refused(reason)) => {
                                Ok(SelectionPrep::Refused(reason))
                            }
                        }
                    }
                }
            })()?
        };
        let (lowered, header_available) = match prep {
            SelectionPrep::Ready(module, header_available) => (module, header_available),
            SelectionPrep::Unowned(table, header_available) => {
                return self.apply_unowned_publication(
                    table,
                    header_available,
                    position,
                    record,
                    session,
                    additions_allowed,
                    pending_views,
                    "live interface selection",
                );
            }
            SelectionPrep::Refused(reason) => {
                self.mark_live_loss("live interface selection", reason);
                return Ok(DiscoveryRecordOutcome::applied(false, true));
            }
        };
        self.note_publication_availability(
            "live interface selection",
            record,
            lowered.tables[0].version,
            header_available,
        );
        self.apply_lowered_module(
            lowered,
            position,
            record.hook_ts_ns,
            session,
            additions_allowed,
            pending_views,
        )
    }

    pub(in crate::discovery::engine) fn propose_selection_claim(
        &mut self,
        binding: &SelectionBindingFact,
        provider: PinnedTimingKey,
        table: &ScannedTable,
        result: &SelectionRequest,
    ) -> Option<ProposedSelectionClaim> {
        let table_file_offset = table.file_offset?;
        let table_key = SelectionTableKey {
            view: binding.view,
            provider: provider.clone(),
            version: result.version,
            flags: result.flags,
        };
        if self.selection.is_table_refused(&table_key) {
            self.publish
                .record_refused_selection("a refused selection table was returned again");
            self.invalidate_selection_coverage(binding.id);
            return None;
        }
        let targets: Vec<_> = table
            .entries
            .iter()
            .map(|entry| {
                plan::SelectionTableTarget::provider_local(
                    binding.object,
                    entry.object_path.clone(),
                    entry.file_offset,
                    entry.name,
                )
            })
            .collect();
        let previous_claims = self
            .selection
            .selection_claims
            .iter()
            .filter(|(claim, _)| selection_table_key(claim) == table_key)
            .map(|(claim, value)| (claim.clone(), value.clone()))
            .collect();
        let mut tables = self.selection.selection_tables.clone();
        if let Some(known) = tables.get(&table_key) {
            if known.object != binding.object
                || known.file_offset != table_file_offset
                || !same_selection_target_set(&known.targets, &targets)
            {
                self.refuse_conflicting_selection(
                    &table_key,
                    "conflicting selection tables shared one returned version and flags",
                );
                self.invalidate_selection_coverage(binding.id);
                return None;
            }
        } else {
            tables.insert(
                table_key.clone(),
                SelectionTableFact {
                    object: binding.object,
                    file_offset: table_file_offset,
                    targets: targets.clone(),
                },
            );
        }
        let mut claims = self.selection.selection_claims.clone();
        for target in targets {
            let key = SelectionClaimKey {
                binding_id: binding.id,
                view: binding.view,
                context: binding.context.get(),
                hook_owner: binding.object,
                provider: provider.clone(),
                selected_object: target.object,
                table_file_offset,
                version: result.version,
                flags: result.flags,
                name: target.name,
                file_offset: target.file_offset,
            };
            claims.insert(
                key,
                SelectionClaim {
                    target: plan::AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    },
                    object_path: target.object_path,
                },
            );
        }
        let pending = PendingSelectionAdmission {
            key: table_key,
            table: SelectionTableFact {
                object: binding.object,
                file_offset: table_file_offset,
                targets: table
                    .entries
                    .iter()
                    .map(|entry| {
                        plan::SelectionTableTarget::provider_local(
                            binding.object,
                            entry.object_path.clone(),
                            entry.file_offset,
                            entry.name,
                        )
                    })
                    .collect(),
            },
            previous_claims,
            previous_tables: self.selection.selection_tables.clone(),
        };
        Some((claims, tables, pending))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn live_candidate_with_selection(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
        selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
        selection_admission: PendingSelectionAdmission,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
    ) -> Result<LiveCandidate> {
        let old_claims = std::mem::replace(&mut self.selection.selection_claims, selection_claims);
        let old_tables = std::mem::replace(&mut self.selection.selection_tables, selection_tables);
        let others_ended = self.others_ended(selection_admission.key.view);
        let result = self.live_candidate_with_pending(
            pinned,
            raw_modules,
            Vec::new(),
            Some(&selection_admission.key),
            &others_ended,
            fresh,
            retired,
            None,
        );
        self.selection.selection_claims = old_claims;
        self.selection.selection_tables = old_tables;
        result.map(|mut candidate| {
            candidate.selection_admission = Some(selection_admission);
            candidate
        })
    }

    pub(in crate::discovery::engine) fn ordinary_selection_view<'a>(
        &'a self,
        record: &DiscoveryRecord,
        binding: &SelectionBindingFact,
        hook_matches: bool,
    ) -> Option<&'a ProcessView> {
        let pid = (record.pid_tgid >> 32) as u32;
        if !binding.attached
            || binding.retired
            || !hook_matches
            || !self.export_context_owns_view(binding.context, binding.view)
        {
            return None;
        }

        self.view_table
            .view(binding.view)
            .filter(|view| view.pid() == pid)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn process_selection_record(
        &mut self,
        queued: &QueuedDiscoveryRecord,
    ) -> DiscoveryRecordOutcome {
        self.process_selection_record_inner(queued, None).unwrap_or(
            DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed),
        )
    }

    pub(in crate::discovery::engine) fn process_selection_record_with_session(
        &mut self,
        queued: &QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> std::result::Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.process_selection_record_inner(
            queued,
            Some((session, additions_allowed, pending_views)),
        )
    }

    /// The selection-record transaction: candidate construction and apply
    /// are loader steps with typed reasons (`Candidate`/`CandidateBuild`,
    /// `Apply`/`CandidateApply`), classified at the site. The dispatch
    /// lifts this through [`Self::lift_dispatch_outcome`]: a fatal rides
    /// as the outer `ObserverFatal` (re-raised, never a record gap) and a
    /// per-process failure settles as the counted record gap.
    pub(in crate::discovery::engine) fn process_selection_record_inner(
        &mut self,
        queued: &QueuedDiscoveryRecord,
        mut transaction: Option<(
            &mut dyn EngineSession,
            &mut bool,
            &mut PendingViewRetirements,
        )>,
    ) -> std::result::Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.note_getter_return(
            (queued.record.pid_tgid >> 32) as u32,
            queued.record.hook_ts_ns,
        );
        let transactional = transaction.is_some();
        let can_attach = transaction
            .as_ref()
            .is_some_and(|(_, additions_allowed, _)| **additions_allowed);
        let record = &queued.record;
        let Some(binding) = self
            .selection
            .selection_bindings
            .get(&record.binding_id)
            .copied()
        else {
            self.mark_live_loss(
                "live interface selection",
                "a selection record named an unknown capture-local binding",
            );
            self.invalidate_silent_selection_coverage();
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        };
        let hook_matches = self
            .inputs
            .hooks()
            .by_id(binding.hook_id)
            .is_some_and(|(_, abi)| abi == binding.abi);
        let identity = DynamicExportIdentity {
            object: binding.object,
            file_offset: binding.file_offset,
            cookie: binding.id,
            abi: binding.abi,
        };
        let pid = (record.pid_tgid >> 32) as u32;
        let ordinary_generation = queued
            .terminal_owner
            .is_none()
            .then(|| self.ordinary_selection_view(record, &binding, hook_matches))
            .flatten()
            .map(|view| (view.id(), view.life()));
        let authorized = if let Some(owner) = queued.terminal_owner {
            binding.attached
                && hook_matches
                && owner == binding.context
                && queued.terminal_exports.contains(&identity)
        } else {
            matches!(ordinary_generation.as_ref(), Some((_, Life::Runs)))
        };
        if !authorized {
            if let Some((view, Life::Ended(proof))) = ordinary_generation
                && !proof.number_taken_again()
            {
                return Ok(DiscoveryRecordOutcome::TerminalSelectionHandoff {
                    view,
                    owner: binding.context,
                });
            }

            self.reject_selection_attribution(binding.id);
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        }

        let Some(request_name) = selection_name_class(record.case_id) else {
            return Ok(self.reject_unattributed_selection(
                binding.id,
                "a selection record carried an unknown request-name class",
            ));
        };
        let Some(request_version) = selection_version_class(record.interface_index) else {
            return Ok(self.reject_unattributed_selection(
                binding.id,
                "a selection record carried an unknown request-version class",
            ));
        };
        if let Some((session, ..)) = &transaction {
            let place = plan::AttachKey {
                object: binding.object,
                file_offset: binding.file_offset,
            };
            self.selection.note_counter(place, &**session);
        }
        let request = SelectionRequest {
            name: request_name,
            version: request_version,
            flags: record.request_flags,
        };
        let module = match self
            .publish
            .capture_facts()
            .module_id_for_object(self.publish.pinned(), binding.object)
        {
            Ok(module) => module,
            Err(_) => {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection binding had no stable provider module",
                ));
            }
        };
        let mut result = None;
        let mut inventory_matches = Vec::new();
        let mut matches_truncated = false;
        let mut read_loss = false;
        let mut assessment_loss = false;
        let mut decoded_table = None;
        if record.return_rv == 0 && record.table_ptr != 0 {
            let Some(result_name) = selection_name_class(record.name_class) else {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection record carried an unknown result-name class",
                ));
            };
            let Some(result_version) = selection_version_class(record.selection_version_class)
            else {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection record carried an unknown result-version class",
                ));
            };
            let observed = SelectionRequest {
                name: result_name,
                version: result_version,
                flags: record.interface_flags,
            };
            self.observe_selection(binding.id, record.hook_ts_ns, true);
            read_loss = matches!(result_name, SelectionNameClass::Unreadable)
                || matches!(result_version, SelectionVersionClass::Unreadable);
            let assessed = (|| -> Result<Vec<LiveInventoryMatch>, ()> {
                let position = self
                    .view_table
                    .position(binding.view)
                    .filter(|&position| {
                        let view = &self.view_table.views()[position];
                        view.pid() == pid && view.still_the_same()
                    })
                    .ok_or(())?;
                let provider = self
                    .publish
                    .pinned()
                    .owned_timing_key(binding.object)
                    .ok_or(())?;
                #[expect(
                    clippy::disallowed_fields,
                    reason = "a file is found by what a program has mapped"
                )]
                let provider_key = self
                    .publish
                    .pinned()
                    .summary(binding.object)
                    .map(|summary| summary.key);
                // Provider-scoped: an unrelated pinned object changing in
                // another process does not invalidate this assessment.
                if !self
                    .publish
                    .pinned()
                    .check_object_unchanged(binding.object)
                    .unwrap_or(false)
                {
                    return Err(());
                }
                let view = &self.view_table.views()[position];
                let budget = &mut self.budget;
                let (_mapping, resolved) = selection_mapping_bracket(
                    record.table_ptr,
                    || {
                        let maps = Self::read_maps(view, budget).map_err(|_| ())?;
                        index_maps_or_refuse(&maps, budget).map_err(|_| ())?;
                        Ok(maps)
                    },
                    || view.still_the_same(),
                    || {
                        self.publish
                            .pinned()
                            .check_object_unchanged(binding.object)
                            .unwrap_or(false)
                    },
                )?;
                let mut matches = if let Resolved::File {
                    device,
                    inode,
                    file_offset,
                    ..
                } = resolved
                    && provider_key == Some(ObjectKey { device, inode })
                {
                    self.publish
                        .capture_facts()
                        .visible_history()
                        .selection_inventory
                        .get(&ExactSelectionTable {
                            view: binding.view,
                            provider,
                            address: record.table_ptr,
                            file_offset,
                        })
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|surface| {
                            let inventory_name = surface.base.name.class();
                            LiveInventoryMatch {
                                surface: surface.clone(),
                                name_agrees: inventory_name.is_some_and(|name| {
                                    result_name.is_readable()
                                        && name.is_readable()
                                        && result_name == name
                                }),
                                version_agrees: result_version.is_readable()
                                    && surface.base.version.is_readable()
                                    && result_version == surface.base.version,
                            }
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                matches.sort();
                matches.dedup();
                Ok(matches)
            })();
            match assessed {
                Ok(matches) => inventory_matches = matches,
                Err(()) => {
                    assessment_loss = true;
                    if queued.terminal_owner.is_none() {
                        self.mark_live_loss(
                            "live interface selection",
                            "a selection result could not be bracketed by one stable live mapping",
                        );
                    }
                }
            }
            if inventory_matches.len() > MAX_LIVE_SELECTION_MATCHES {
                inventory_matches.truncate(MAX_LIVE_SELECTION_MATCHES);
                matches_truncated = true;
            }
            result = Some(observed);
        } else if record.return_rv == 0 {
            self.observe_selection(binding.id, record.hook_ts_ns, true);
            read_loss = true;
        } else {
            self.observe_selection(binding.id, record.hook_ts_ns, false);
        }

        let authority_shape = request.name == SelectionNameClass::ExactStandard
            && result
                .as_ref()
                .is_some_and(|result| result.name == SelectionNameClass::ExactStandard)
            && result.as_ref().is_some_and(|result| {
                matches!(
                    result.version,
                    SelectionVersionClass::V3_0
                        | SelectionVersionClass::V3_1
                        | SelectionVersionClass::V3_2
                ) && matches!(result.flags, 0 | cryptoki_sys::CKF_INTERFACE_FORK_SAFE)
            });
        if transactional
            && inventory_matches.is_empty()
            && !assessment_loss
            && !read_loss
            && authority_shape
        {
            let decoded = self
                .view_table
                .view(binding.view)
                .filter(|view| view.pid() == pid)
                .ok_or(())
                .and_then(|view| {
                    // Provider-scoped decode brackets (before and after
                    // the read): only this binding's provider stability
                    // proves the decoded table's attribution.
                    if !self
                        .publish
                        .pinned()
                        .check_object_unchanged(binding.object)
                        .unwrap_or(false)
                    {
                        return Err(());
                    }
                    let layout = self
                        .publish
                        .pinned()
                        .abi_for(binding.object)
                        .map(target_layout)
                        .ok_or(())?;
                    let (mapping, table) = if let Some((session, _, _)) = transaction.as_mut() {
                        session.read_selection_table(
                            view,
                            record.table_ptr,
                            layout,
                            &mut self.budget,
                        )?
                    } else {
                        Self::read_selection_table(
                            view,
                            record.table_ptr,
                            layout,
                            &mut self.budget,
                        )?
                    };
                    if !self
                        .publish
                        .pinned()
                        .check_object_unchanged(binding.object)
                        .unwrap_or(false)
                    {
                        return Err(());
                    }
                    #[expect(
                        clippy::disallowed_fields,
                        reason = "a file is found by what a program has mapped"
                    )]
                    let provider = self.publish.pinned().summary(binding.object).ok_or(())?.key;
                    let table_owned = ObjectKey::of(&mapping) == provider
                        && table.entries.iter().all(|entry| entry.object == provider);
                    table_owned.then_some(table).ok_or(())
                });
            match decoded {
                Ok(table) => decoded_table = Some(table),
                Err(()) => assessment_loss = true,
            }
        }

        let mut tuple = LiveSelectionTuple {
            module,
            request,
            rv: record.return_rv,
            result,
            inventory_matches: inventory_matches.clone(),
            authority: if !inventory_matches.is_empty()
                && !read_loss
                && !assessment_loss
                && result
                    .as_ref()
                    .is_some_and(|result| result.name.is_readable() && result.version.is_readable())
            {
                SelectionAuthority::Inventory
            } else {
                SelectionAuthority::None
            },
            count: 1,
        };
        let claim_will_truncate = matches_truncated
            || !self
                .publish
                .capture_facts()
                .can_record_selection_claim(&tuple);
        let unmatched = result.is_some() && inventory_matches.is_empty() && !assessment_loss;
        let mut claim_authorized = false;
        if unmatched
            && can_attach
            && queued.terminal_owner.is_none()
            && !claim_will_truncate
            && !read_loss
            && !matches_truncated
            && self
                .selection
                .is_record_past_losses(record.hook_ts_ns, binding.id)
            // An inventory cut short may lack the very table this result
            // matches, whatever process it came from.
            && !self
                .publish
                .capture_facts()
                .visible_history()
                .selection_inventory_truncated
            && authority_shape
            && result.as_ref().is_some_and(|result| {
                decoded_table.as_ref().is_some_and(|table| {
                    table.walk == "full" && SelectionVersionClass::of(table.version.0, table.version.1) == result.version
                })
            })
            && let (Some(table), Some(result), Some(provider)) = (
                decoded_table.as_ref(),
                result.as_ref(),
                self.publish.pinned().owned_timing_key(binding.object),
            )
            && let Some((claims, tables, pending)) =
                self.propose_selection_claim(&binding, provider, table, result)
        {
            let raw_modules: Vec<_> = self
                .publish
                .modules()
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            // No tick events here: committed carried views ride through
            // this rebuild and the choke denies them (spec §3).
            let candidate = match self.live_candidate_with_selection(
                self.publish.pinned().clone(),
                raw_modules,
                claims,
                tables,
                pending,
                &BTreeSet::new(),
                &BTreeSet::new(),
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
            if let Some((session, additions_allowed, pending_views)) = transaction {
                let outcome = match self.apply_candidate_for(
                    session,
                    candidate,
                    additions_allowed,
                    binding.view,
                ) {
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
                self.queue_apply_outcome(&outcome, pending_views);
                claim_authorized = outcome.selection_authorized;
                if !claim_authorized {
                    self.mark_live_loss(
                        "live interface selection",
                        "an eligible selection-only table was refused by the attach transaction",
                    );
                }
                if claim_authorized
                    && let (Some(table), Some(provider)) = (
                        decoded_table.as_ref(),
                        self.publish.pinned().owned_timing_key(binding.object),
                    )
                {
                    self.record_selection_occurrences(module, provider, table);
                }
            } else {
                self.mark_live_loss(
                    "live interface selection",
                    "an eligible selection-only table had no attach transaction",
                );
            }
        }
        if claim_authorized {
            tuple.authority = SelectionAuthority::SelectionCountOnly;
        }
        let selection_became_truncated = self.publish.record_selection(tuple, matches_truncated);
        // Recording always mutates history (a re-recorded tuple still
        // bumps its count), so selection evidence dirties the inputs.
        self.note_facts_mutated();
        if selection_became_truncated {
            self.invalidate_silent_selection_coverage();
        }
        if read_loss {
            self.record_selection_loss_for(
                binding.id,
                "a successful selection result was unreadable",
            );
        }
        if assessment_loss {
            self.record_selection_loss_for(
                binding.id,
                if queued.terminal_owner.is_some() {
                    "a terminal selection result had no stable live table assessment"
                } else {
                    "a selection result had no stable live table assessment"
                },
            );
        } else if unmatched && !claim_authorized {
            self.record_selection_loss_for(
                binding.id,
                "a successful selection result matched no inventory table",
            );
        }
        if transactional {
            self.project_capture_facts();
        }
        Ok(DiscoveryRecordOutcome::applied(claim_authorized, true))
    }

    pub(in crate::discovery::engine) fn selection_binding_candidate(
        &mut self,
        context: LoaderContextId,
        view: ProcessViewId,
        object: PinnedObjectId,
        file_offset: u64,
        hook_id: u32,
        provider: plan::ModuleId,
    ) -> Option<SelectionBindingFact> {
        if let Some(binding) = self.selection.selection_bindings.values().find(|binding| {
            binding.context == context
                && binding.object == object
                && binding.file_offset == file_offset
                && binding.abi == HookAbi::Interface
        }) {
            return Some(*binding);
        }
        let Some(id) = self.selection.next_selection_binding_id.take() else {
            self.mark_partial(
                "live selection hook",
                "the capture-local selection binding ID space was exhausted",
            );
            return None;
        };
        self.selection.next_selection_binding_id = id.checked_add(1);
        Some(SelectionBindingFact {
            id,
            context,
            view,
            object,
            file_offset,
            hook_id,
            abi: HookAbi::Interface,
            attached: false,
            retired: false,
            provider,
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::Uncovered,
        })
    }
}
