//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/getter.rs

use super::*;

impl Engine {
    /// Classifies the exact live-loader context this view owns after an arming
    /// attempt. Re-arming the same context in one load kind updates its entry
    /// rather than adding a second — that is what makes the published counts
    /// per-context and not per-record — while the load kind stays partitioned.
    pub(in crate::discovery::engine) fn record_loader_arm(
        &mut self,
        view: ProcessViewId,
        initial_set: bool,
    ) {
        let bound = self
            .loader_registry
            .ids_for_view(view)
            .into_iter()
            .find(|id| !self.loader_registry.is_tombstoned(*id));
        let (bound_key, bound) = match bound {
            None => (LoaderAggregateKey::Unbound, false),
            Some(id) => match self
                .loader_registry
                .context(id)
                .and_then(|context| self.publish.pinned().owned_timing_key(context.spec.loader))
            {
                Some(key) => (LoaderAggregateKey::Bound(key), true),
                None => {
                    self.mark_live_loss(
                        "live loader discovery",
                        "loader context has no stable aggregation identity",
                    );
                    (LoaderAggregateKey::BoundUnkeyed(id), true)
                }
            },
        };
        let class = LoaderContextClass { bound, initial_set };
        if class.bound {
            // A bind supersedes a stale Unbound entry for the same view
            // and load kind: the earlier arm bound nothing, and the
            // aggregate counts contexts, not attempts — keeping both
            // would count one live context as bound and unavailable.
            self.getter
                .loader_contexts
                .remove(&(view, LoaderAggregateKey::Unbound, initial_set));
        }
        self.getter
            .loader_contexts
            .entry((view, bound_key, initial_set))
            .and_modify(|known| known.bound = class.bound)
            .or_insert(class);
    }

    /// Whether an accepted manifest names getters. Every table such a
    /// getter leads to attaches only after the getter returned it (or
    /// never, when the program fetched it before its hook attached), and
    /// no pause covers a getter return: calls in that window can be
    /// missed, so the capture always names it.
    pub(crate) fn getter_manifest_active(&self) -> bool {
        manifests_name_getters(self.inputs.manifests())
    }

    pub(in crate::discovery::engine) fn process_export_record(
        &mut self,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        if interface_list_is_truncated(record) {
            self.intake.note_truncated(1);
            self.mark_live_loss(
                "live interface discovery",
                "an interface-list invocation exceeded the fixed 16-record producer bound",
            );
        }
        let pid = (record.pid_tgid >> 32) as u32;
        self.note_getter_return(pid, record.hook_ts_ns);
        self.note_getter_answer(record);
        let Some(position) = self.view_table.position_for(pid, record.hook_ts_ns) else {
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            self.mark_live_loss(
                "live export discovery",
                "an export record had no retained process generation",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::ExportNoRetainedView,
            ));
        };
        // Export preparation (maps read/index/lower): failures propagate
        // typed to the batch record arm (routing-guard and resource markers
        // still escalate via the classifier). The closure keeps the `view`
        // borrow local.
        enum ExportPrep {
            Ready(ScannedModule, bool),
            Unowned(ScannedTable, bool),
            Refused(&'static str),
        }
        let prep: ExportPrep = {
            let view = &self.view_table.views()[position];
            (|| -> Result<ExportPrep, LoaderStepError> {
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
                match lower_export_record(
                    view,
                    &index,
                    self.inputs.hooks(),
                    record,
                    &mut self.budget,
                ) {
                    Err(error) => Err(classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetParse,
                        error,
                    )),
                    Ok(Some((module, header_available))) => {
                        Ok(ExportPrep::Ready(module, header_available))
                    }
                    // The prefix path owns file-backed tables only; anything
                    // a factory published that it cannot own — heap wrappers,
                    // anonymous-BSS tables, bare list-element addresses —
                    // validates through the heap contract instead.
                    Ok(None) => {
                        match lower_heap_publication_record(
                            view,
                            &index,
                            self.inputs.hooks(),
                            record,
                            self.publish.modules(),
                            &mut self.budget,
                            None,
                        ) {
                            Err(error) => Err(classify_loader_step_error(
                                LoaderStep::Scan,
                                LoaderHelper::TargetParse,
                                error,
                            )),
                            Ok(HeapLowerOutcome::Admitted(module, header_available)) => {
                                Ok(ExportPrep::Ready(module, header_available))
                            }
                            Ok(HeapLowerOutcome::Unowned(table, header_available)) => {
                                Ok(ExportPrep::Unowned(table, header_available))
                            }
                            Ok(HeapLowerOutcome::Refused(reason)) => {
                                Ok(ExportPrep::Refused(reason))
                            }
                        }
                    }
                }
            })()?
        };
        let (lowered, header_available) = match prep {
            ExportPrep::Ready(module, header_available) => (module, header_available),
            ExportPrep::Unowned(table, header_available) => {
                return self.apply_unowned_publication(
                    table,
                    header_available,
                    position,
                    record,
                    session,
                    additions_allowed,
                    pending_views,
                    "live export discovery",
                );
            }
            ExportPrep::Refused(reason) => {
                self.mark_live_loss("live export discovery", reason);
                return Ok(DiscoveryRecordOutcome::Rejected(
                    RecordRejection::ExportNoLowerableOwner,
                ));
            }
        };
        self.note_publication_availability(
            "live export discovery",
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

    pub(in crate::discovery::engine) fn collect_dynamic_export_work(
        &mut self,
        context: LoaderContextId,
        modules: &[ScannedModule],
        pinned: &PinnedObjects,
        session: &dyn EngineSession,
        terminal: bool,
        terminal_exports: &[DynamicExportIdentity],
    ) -> CollectedExportWork {
        let mut collected = CollectedExportWork {
            dynamic: Vec::new(),
            count_only_seeds: Vec::new(),
            required_seed_complete: true,
        };
        let mut seed_keys = BTreeSet::new();
        for module in modules {
            let actionable_exports: Vec<_> = module
                .exports
                .iter()
                .filter(|name| {
                    !session.capture_policy().is_aggregate()
                        || self.inputs.hooks().abi(name) != Some(HookAbi::Interface)
                })
                .collect();
            if actionable_exports.is_empty() {
                continue;
            }
            let requires_seed = actionable_exports
                .iter()
                .any(|name| name.as_str() == "C_GetFunctionList");
            let Some(object) = pinned.id_for_scanned(module, module.key, &module.path) else {
                if requires_seed {
                    collected.required_seed_complete = false;
                    self.mark_partial(
                        "live export hook",
                        "a C_GetFunctionList seed lacked an exact pinned module object",
                    );
                }
                continue;
            };
            let timing_key = pinned.owned_timing_key(object);
            let snapshot = match pinned.file_for(object) {
                Some(file) => match read_pinned_elf(pinned, object, &file, &mut self.budget) {
                    Ok(snapshot) => Some(snapshot),
                    Err(reason) => {
                        collected.required_seed_complete = false;
                        self.mark_partial("live export hook", &reason);
                        if reason == CHANGED_AT_EVERY_READ {
                            self.read_again_next_pass(module.view);
                        }
                        // Which exports it has is not known, so none is
                        // reported as missing.
                        if let Some(timing_key) = &timing_key {
                            self.timings.lose(timing_key);
                        }
                        continue;
                    }
                },
                None => None,
            };
            if requires_seed {
                let seed = snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .defined_symbol("C_GetFunctionList")
                        .ok()
                        .flatten()
                        .filter(|fact| snapshot.is_executable_offset(fact.file_offset))
                });
                if let Some(seed) = seed {
                    if seed_keys.insert((object, seed.file_offset)) {
                        collected.count_only_seeds.push(CountOnlySeedWork {
                            object,
                            object_path: module.path.clone(),
                            file_offset: seed.file_offset,
                        });
                    }
                } else {
                    collected.required_seed_complete = false;
                    self.mark_partial(
                        "live export hook",
                        "an export hook was absent or outside an executable ELF segment",
                    );
                }
            }
            for name in actionable_exports {
                let Some(abi) = self.inputs.hooks().abi(name) else {
                    continue;
                };
                let Some(hook_id) = self.inputs.hooks().id(name) else {
                    continue;
                };
                let fact = snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .defined_symbol(name)
                        .ok()
                        .flatten()
                        .filter(|fact| snapshot.is_executable_offset(fact.file_offset))
                });
                let Some(fact) = fact else {
                    if let Some(timing_key) = &timing_key {
                        self.timings.lose(timing_key);
                    }
                    self.mark_partial(
                        "live export hook",
                        "an export hook was absent or outside an executable ELF segment",
                    );
                    continue;
                };
                self.push_export_site_work(
                    context,
                    None,
                    pinned,
                    object,
                    &timing_key,
                    fact.file_offset,
                    abi,
                    hook_id,
                    session,
                    terminal,
                    terminal_exports,
                    &mut collected,
                );
            }
        }
        collected
    }

    /// A file of this program did not hold still: the next pass scans the
    /// program again, unless that happened too often.
    pub(in crate::discovery::engine) fn read_again_next_pass(&mut self, view: ProcessViewId) {
        let pid = self.view_table.view(view).map(ProcessView::pid);
        if let Some(pid) = pid.filter(|pid| self.tick.retry_cut_scan(*pid)) {
            self.request_again(pid);
        }
    }

    /// Queues one export site's attach work under `context`: its cookie
    /// (or its selection binding for an interface getter), and whether
    /// the session already holds it. Shared by `.dynsym` exports and by
    /// manifest-located getters, so both reach one attach and one record
    /// path. `view` names the owner when `context` is not a loader
    /// context (a view-owned manifest-getter context).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn push_export_site_work(
        &mut self,
        context: LoaderContextId,
        view: Option<ProcessViewId>,
        pinned: &PinnedObjects,
        object: PinnedObjectId,
        timing_key: &Option<PinnedTimingKey>,
        file_offset: u64,
        abi: HookAbi,
        hook_id: u32,
        session: &dyn EngineSession,
        terminal: bool,
        terminal_exports: &[DynamicExportIdentity],
        collected: &mut CollectedExportWork,
    ) {
        let selection_binding = if abi == HookAbi::Interface {
            let Some(view) = view.or_else(|| {
                self.loader_registry
                    .context(context)
                    .map(|context| context.spec.view)
            }) else {
                collected.required_seed_complete = false;
                self.mark_partial(
                    "live selection hook",
                    "an interface hook had no retained loader context",
                );
                return;
            };
            if terminal
                && !self.selection.bindings().values().any(|binding| {
                    binding.context == context
                        && binding.object == object
                        && binding.file_offset == file_offset
                        && binding.abi == abi
                })
            {
                return;
            }
            if collected.dynamic.iter().any(|work| {
                work.selection_binding.is_some_and(|binding| {
                    binding.context == context
                        && binding.object == object
                        && binding.file_offset == file_offset
                        && binding.abi == abi
                })
            }) {
                return;
            }
            let provider = match self
                .publish
                .capture_facts()
                .module_id_for_object(pinned, object)
            {
                Ok(provider) => provider,
                Err(error) => {
                    collected.required_seed_complete = false;
                    self.mark_partial("live selection hook", &error.to_string());
                    return;
                }
            };
            let Some(binding) = self.selection_binding_candidate(
                context,
                view,
                object,
                file_offset,
                hook_id,
                provider,
            ) else {
                collected.required_seed_complete = false;
                return;
            };
            Some(binding)
        } else {
            let facts = self.publish.capture_facts();
            if let Ok(library) = facts.module_id_for_object(pinned, object) {
                (self.selection).note_getter_hook(hook_id, abi, library, file_offset);
            }
            None
        };
        let cookie = if let Some(binding) = selection_binding {
            binding.id
        } else {
            let context_case_id = (context.get() - 1) as u8;
            let Some(cookie) = export_attach_cookie(object.0, context_case_id, hook_id) else {
                collected.required_seed_complete = false;
                self.mark_partial(
                    "live export hook",
                    "an export hook identity did not fit the checked attachment cookie",
                );
                return;
            };
            cookie
        };
        collected.dynamic.push(DynamicExportWork {
            context,
            module: timing_key.clone(),
            object,
            file_offset,
            cookie,
            abi,
            already_attached: if terminal {
                terminal_exports.contains(&DynamicExportIdentity {
                    object,
                    file_offset,
                    cookie,
                    abi,
                })
            } else {
                session.has_dynamic_export(context, (object, file_offset), cookie, abi)
            },
            selection_binding,
        });
    }

    /// The generation changed around a dynamic export attachment: loss,
    /// unless its group exited or is in its final exit, which can make no
    /// further call through the hook. Timing proof goes either way.
    pub(in crate::discovery::engine) fn mark_export_generation_change(
        &mut self,
        view: ProcessViewId,
    ) {
        if self.original_ending(view) {
            self.invalidate_causal_timing();
            return;
        }
        self.mark_partial(
            "live export hook",
            "the process generation changed around a dynamic export attachment",
        );
    }

    /// Attaches one view's export getter hooks: the `.dynsym` exports of
    /// its scanned modules and the getters a trusted manifest located.
    /// The outcome joins both: retire/skipped/attached when either says
    /// so, complete only when both are.
    pub(in crate::discovery::engine) fn attach_refreshed_exports(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let modules = self.attach_refreshed_module_exports(view, session, additions_allowed);
        let getters = self.attach_manifest_getters(view, session, additions_allowed);
        let outcome = (
            modules.0 || getters.0,
            modules.1 && getters.1,
            modules.2 || getters.2,
            modules.3 || getters.3,
        );
        // A half that skipped nothing listed its hooks, if it has any.

        if !modules.2 {
            self.attach_debt.note_listed(view, ExportKind::ModuleExport);
        }
        if !getters.2 {
            self.attach_debt
                .note_listed(view, ExportKind::ManifestGetter);
        }
        outcome
    }

    /// Typed loader-attach resolution for `view`: the single predicate
    /// shared by refreshed-export and manifest-getter attach. Counts
    /// attached, non-tombstoned contexts first (ambiguity can never
    /// retry), then admits a retry only for an empty registry with the
    /// typed deferred re-arm mark for exactly this view on its queued
    /// refresh. View-scoped (never pid-only): a mark for another view
    /// sharing the pid does not retry this view.
    pub(in crate::discovery::engine) fn resolve_loader_attach(
        &self,
        view: ProcessViewId,
    ) -> LoaderAttachResolution {
        let attached: Vec<_> = self
            .loader_registry
            .ids_for_view(view)
            .into_iter()
            .filter(|context| {
                !self.loader_registry.is_tombstoned(*context)
                    && self
                        .loader_registry
                        .context(*context)
                        .is_some_and(|context| context.was_attached)
            })
            .collect();
        match attached.as_slice() {
            [context] => LoaderAttachResolution::Unique(*context),
            [] => {
                if !self.loader_registry.ids_for_view(view).is_empty() {
                    return LoaderAttachResolution::NoneNoContext;
                }
                let deferred = self
                    .view_table
                    .view(view)
                    .and_then(|found| self.refresh_queue.get(&found.pid()))
                    .is_some_and(|request| request.deferred_rearm == Some(view));
                if deferred {
                    LoaderAttachResolution::NoneDeferredRearm
                } else {
                    LoaderAttachResolution::NoneNoContext
                }
            }
            _ => LoaderAttachResolution::Ambiguous(attached.len()),
        }
    }

    pub(in crate::discovery::engine) fn attach_refreshed_module_exports(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let modules: Vec<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view == view && !module.scanned.exports.is_empty())
            .map(|module| module.scanned.clone())
            .collect();
        if modules.is_empty() {
            return (false, true, false, false);
        }
        let attached: Vec<_> = self
            .loader_registry
            .ids_for_view(view)
            .into_iter()
            .filter(|context| {
                !self.loader_registry.is_tombstoned(*context)
                    && self
                        .loader_registry
                        .context(*context)
                        .is_some_and(|context| context.was_attached)
            })
            .collect();
        let [context] = attached.as_slice() else {
            // An ending group has no arm and needs no hook: it cannot call
            // or load again, so there is nothing left to attach.
            if attached.is_empty() && self.original_ending(view) {
                self.invalidate_causal_timing();
                return (false, true, false, false);
            }
            // Typed resolution shared with the manifest-getter site: retry
            // only a deferred re-arm (empty registry plus the re-arm mark
            // for this view). Ambiguity and missing context without a mark
            // file with their typed cause: the transient may settle at
            // capture end, the ambiguity never does.
            match self.resolve_loader_attach(view) {
                LoaderAttachResolution::NoneDeferredRearm => {
                    return self.skip_unlisted_exports(
                        view,
                        ExportKind::ModuleExport,
                        *additions_allowed,
                    );
                }
                resolution => {
                    let cause = loader_context_gap_cause(resolution);
                    self.note_loader_context_gap(view, cause, LoaderContextGapSubject::Export);
                    self.mark_partial(
                        "live export hook",
                        "a refreshed provider had no unique attached loader context",
                    );
                    return (false, false, false, false);
                }
            }
        };
        self.note_loader_context_attached(view, LoaderContextGapSubject::Export);
        let pinned = self.publish.pinned().clone();
        let collected =
            self.collect_dynamic_export_work(*context, &modules, &pinned, session, false, &[]);
        let (retire, complete, skipped, attached) = self.attach_export_work(
            view,
            &collected.dynamic,
            ExportPass::View(ExportKind::ModuleExport),
            session,
            additions_allowed,
        );
        (
            retire,
            complete && collected.required_seed_complete,
            skipped,
            attached,
        )
    }

    /// Attaches every initial view's dynamic exports; returns whether any
    /// hook newly attached (publication detection, not counting coverage).
    /// Stamp candidates are current views outside
    /// `startup_arms_attempted`, the exact set the arm phase presented
    /// (startup arming fills it; the owned prearm records its child):
    /// only they can have skipped their arm, so only they are stamped —
    /// an attempted arm keeps its honest gap.
    pub(in crate::discovery::engine) fn attach_initial_exports(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
    ) -> bool {
        let views: Vec<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let startup: Vec<_> = views
            .iter()
            .copied()
            .filter(|view| !self.owned_run_view(*view))
            .collect();
        self.getter.startup_views.extend(startup);
        // Views admitted during arming (via the service yields between
        // arms — a fork-after-attach newcomer lands here while the
        // "capturing" gates are already released) were never presented:
        // stamp the deferred re-arm each owes, so their export attach
        // retries on the typed path instead of filing a stale no-context
        // gap for an arm that never ran. The queued refresh re-drives
        // them on the first live tick, whose arm attempt consumes the
        // mark. Stride-exhausted candidates defer past this attach with
        // their refresh already queued, like an H-1 deferral.
        let candidates: Vec<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| !self.getter.startup_arms_attempted.contains(&view.id()))
            .map(|view| (view.id(), view.pid(), view.uses_pidfd_pin()))
            .collect();
        #[cfg(test)]
        let stamp_stride = self.getter.stamp_stride_for_test.unwrap_or(GRAPH_STRIDE);
        #[cfg(not(test))]
        let stamp_stride = GRAPH_STRIDE;
        let deferred = self.stamp_skipped_arm_marks(&candidates, stamp_stride);
        let mut export_incomplete = BTreeSet::new();
        let mut attached_any = false;
        for view in views {
            if deferred.contains(&view) {
                export_incomplete.insert(view);
                continue;
            }
            let outcome = self.attach_refreshed_exports(view, session, additions_allowed);
            attached_any |= outcome.3;
            self.book_export_attach(
                view,
                outcome,
                *additions_allowed,
                pending_views,
                closure,
                &mut export_incomplete,
            );
        }
        // A generation lost mid-attach closes additions and skips every
        // later view's exports, leaving it armed with hooks absent and its
        // startup attach spent. Request it like the tick path does, so the
        // next tick attaches its exports. Open-additions skips were
        // requested by `book_export_attach` as they happened.
        if !*additions_allowed {
            self.request_skipped_export_views(SkipOrigin::StartupClosed, &export_incomplete);
        }
        attached_any
    }

    /// Whether `context` is the live attach owner of `view`'s export
    /// hooks: a retained untombstoned loader context of that view, or the
    /// view's own manifest getter owner.
    pub(in crate::discovery::engine) fn export_context_owns_view(
        &self,
        context: LoaderContextId,
        view: ProcessViewId,
    ) -> bool {
        self.getter.view_getter_contexts.get(&view) == Some(&context)
            || self.loader_registry.context(context).is_some_and(|loader| {
                loader.spec.view == view && !self.loader_registry.is_tombstoned(context)
            })
    }
}

/// The symbols of a pinned file. The check before a hook is set only compares
/// the file of that moment with the pinned bytes. A file that had other bytes
/// for a while passes it, so those must not be what was read here.
fn read_pinned_elf(
    pinned: &PinnedObjects,
    object: PinnedObjectId,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> std::result::Result<ElfSnapshot, String> {
    let (snapshot, _) = read_steady(file, |_| {
        let soon = crate::clock::now() + SOON;
        let answer = answers_by([object], soon, |object, _| pinned.object_answer(object));
        match answer.into_values().next() {
            Some(Ok(FileAnswer::Proven)) => read_elf_snapshot(file, budget),
            Some(Err(error)) => Err(error),
            Some(Ok(FileAnswer::Reading)) => Err(CHANGED_AT_EVERY_READ.into()),
            _ => Err("the library changed after it was found".into()),
        }
    })?;
    Ok(snapshot)
}
