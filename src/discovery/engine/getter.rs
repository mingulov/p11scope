//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Classifies the exact live-loader context this view owns after an arming
    /// attempt. Re-arming the same context in one load kind updates its entry
    /// rather than adding a second — that is what makes the published counts
    /// per-context and not per-record — while the load kind stays partitioned.
    pub(super) fn record_loader_arm(&mut self, view: ProcessViewId, initial_set: bool) {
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
                .and_then(|context| self.pinned.owned_timing_key(context.spec.loader))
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
            self.loader_contexts
                .remove(&(view, LoaderAggregateKey::Unbound, initial_set));
        }
        self.loader_contexts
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
        manifests_name_getters(&self.manifests)
    }

    pub(super) fn process_export_record(
        &mut self,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        if interface_list_is_truncated(record) {
            self.discovery_truncated = self.discovery_truncated.saturating_add(1);
            self.mark_live_loss(
                "live interface discovery",
                "an interface-list invocation exceeded the fixed 16-record producer bound",
            );
        }
        let pid = (record.pid_tgid >> 32) as u32;
        self.note_getter_return(pid);
        let Some(position) = self.views.iter().position(|view| view.pid() == pid) else {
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
            let view = &self.views[position];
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
                match lower_export_record(view, &index, &self.hooks, record, &mut self.budget) {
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
                            &self.hooks,
                            record,
                            &self.modules,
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

    pub(super) fn collect_dynamic_export_work(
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
                        || self.hooks.abi(name) != Some(HookAbi::Interface)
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
                Some(file) => match read_elf_snapshot(file, &mut self.budget) {
                    Ok(snapshot) => Some(snapshot),
                    Err(reason) => {
                        collected.required_seed_complete = false;
                        self.mark_partial("live export hook", &reason);
                        None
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
                let Some(abi) = self.hooks.abi(name) else {
                    continue;
                };
                let Some(hook_id) = self.hooks.id(name) else {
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

    /// Queues one export site's attach work under `context`: its cookie
    /// (or its selection binding for an interface getter), and whether
    /// the session already holds it. Shared by `.dynsym` exports and by
    /// manifest-located getters, so both reach one attach and one record
    /// path. `view` names the owner when `context` is not a loader
    /// context (a view-owned manifest-getter context).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_export_site_work(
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
                && !self.selection_bindings.values().any(|binding| {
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
            let provider = match self.capture_facts.module_id_for_object(pinned, object) {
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
    pub(super) fn mark_export_generation_change(&mut self, view: ProcessViewId) {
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
    pub(super) fn attach_refreshed_exports(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let modules = self.attach_refreshed_module_exports(view, session, additions_allowed);
        let getters = self.attach_manifest_getters(view, session, additions_allowed);
        (
            modules.0 || getters.0,
            modules.1 && getters.1,
            modules.2 || getters.2,
            modules.3 || getters.3,
        )
    }

    /// The getters every accepted manifest located (`getters[]`) whose
    /// exact pinned object `view` maps executable, as
    /// `(object, file_offset, name)`. A manifest getter names code by file
    /// offset in one pinned file, so it applies to any process mapping
    /// that file: a statically linked program that exports nothing too.
    pub(super) fn manifest_getter_sites(
        &mut self,
        view: ProcessViewId,
    ) -> Result<Vec<(PinnedObjectId, u64, String)>> {
        let mut sites = Vec::new();
        for manifest in &self.manifests {
            for getter in &manifest.getters {
                let Resolution::Resolved {
                    object,
                    file_offset,
                } = &getter.resolution
                else {
                    continue;
                };
                let Some(id) = capture_manifest_object_key(manifest, *object)
                    .and_then(|(key, path)| self.pinned.id_for_manifest(key, path))
                else {
                    continue;
                };
                sites.push((id, *file_offset, getter.name.clone()));
            }
        }
        if sites.is_empty() {
            return Ok(sites);
        }
        let Some(position) = self
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return Ok(Vec::new());
        };
        let maps = Self::read_maps(&self.views[position], &mut self.budget)?;
        let mapped: BTreeSet<ObjectKey> = maps
            .iter()
            .filter(|mapping| mapping.permissions[2] == b'x')
            .map(ObjectKey::of)
            .collect();
        // Both pin domains count: the held fd's key and the kernel's own
        // maps rendering of it (they differ on Btrfs and old overlays).
        sites.retain(|(id, _, _)| {
            mapped.iter().any(|key| {
                self.pinned
                    .object_matches_key(*id, key.device.major, key.device.minor, key.inode)
            })
        });
        sites.sort();
        sites.dedup();
        Ok(sites)
    }

    /// Stamps the typed deferred re-arm each skipped loader arm owes its
    /// view: the export attach then retries on the existing
    /// [`LoaderAttachResolution::NoneDeferredRearm`] path instead of filing
    /// a stale no-context gap for an arm that never ran. `candidates` is
    /// the pass's exact typed never-attempted set as precomputed
    /// `(view, pid, pidfd pin)` triples (startup: current views minus
    /// views presented to the arm phase; ticks: the skipped arm order) —
    /// never inferred from an empty registry, and precomputed so the
    /// pass performs no view-list scans of its own. Only live views
    /// whose scanned exports the attach would hook through a loader
    /// context are stamped: gated (provider-free) views and export-less
    /// views (their attach early-returns) queue no refresh, exec-protocol
    /// entries keep their exact queued state (their handshake drives the
    /// re-arm), ambiguous or prepared-but-unattached registries keep
    /// their fail-closed filing, and dead views keep today's filing
    /// (their exit accounting owns them). Like the `Deferred` arm
    /// outcome, a refused queue stamps nothing, so no retry is owed it
    /// cannot re-drive.
    ///
    /// Per-pass stride (INV-2): every candidate is charged before any of
    /// its scans or native work runs. The charge is the pin price (one
    /// unit for a pidfd poll, five for a fallback `/proc` start-time
    /// proof — worst case per the metered generation contract: four for
    /// open/close/read-to-end plus one possible pid probe) plus five
    /// more when its pid holds no queue entry yet (worst case for the
    /// owner-resolution probe a fresh insert performs). The charge
    /// covers the candidate's whole evaluation (registry scan, liveness
    /// probe, guard scans, queue work); the only uncharged work per
    /// candidate is O(1) map bookkeeping (entry checks, length checks).
    /// Production passes `GRAPH_STRIDE`. Candidates past the stride
    /// defer only on a pre-existing entry (zero new native work) and
    /// are returned for the caller to skip past this pass's export
    /// attach, so no gap files for an arm that never ran; the next pass
    /// re-evaluates them. Without an entry they fall through to honest
    /// filing: re-drive without native work is impossible. This pass
    /// deliberately does not consult the frame deadline: the stride
    /// bounds it independently of wall time.
    pub(super) fn stamp_skipped_arm_marks(
        &mut self,
        candidates: &[(ProcessViewId, u32, bool)],
        max_units: usize,
    ) -> BTreeSet<ProcessViewId> {
        let mut deferred = BTreeSet::new();
        let mut units = 0usize;
        for (view_id, pid, pidfd) in candidates.iter().copied() {
            let mut cost = if pidfd { 1usize } else { 5usize };
            if self.refresh_queue.get(&pid).is_none() {
                cost += 5;
            }
            if units + cost > max_units {
                if self.refresh_queue.get(&pid).is_some() {
                    deferred.insert(view_id);
                }
                continue;
            }
            units += cost;
            #[cfg(test)]
            {
                self.stamp_units_spent_for_test += cost as u64;
            }
            if self.loader_registry.has_context_for_view(view_id) {
                continue;
            }
            let live = self
                .views
                .iter()
                .find(|candidate| candidate.id() == view_id)
                .is_some_and(|view| view.still_the_same());
            if !live {
                continue;
            }
            if !self
                .modules
                .iter()
                .any(|module| module.scanned.view == view_id && !module.scanned.exports.is_empty())
            {
                continue;
            }
            // An exec-protocol entry drives its own re-arm (binding, owner
            // and serial are pinned for the handshake): a loader mark here
            // would perturb its exact queued state, so the protocol keeps
            // the view and the attach files as before.
            if self
                .refresh_queue
                .get(&pid)
                .is_some_and(|request| request.exec_binding.is_some())
            {
                continue;
            }
            // No gating check: scanned exports imply ownership, and owned
            // views are never gated, so every view reaching here is
            // ungated by construction. (The U-07 sweep keeps its own gate
            // check: it also covers provider-free views.)
            if self.queue_stamp_redrive(pid)
                && let Some(request) = self.refresh_queue.get_mut(&pid)
            {
                request.deferred_rearm = Some(view_id);
            }
        }
        deferred
    }

    /// Queues a stamp re-drive refresh that can never trigger queue
    /// relief I/O: requests go only to pids that already hold an entry
    /// or when the queue has room. Returns whether an entry exists
    /// afterwards; without one the caller lets the attach file
    /// honestly instead of deferring silently.
    pub(super) fn queue_stamp_redrive(&mut self, pid: u32) -> bool {
        if self.refresh_queue.get(&pid).is_none() && self.refresh_queue.len() >= MAX_PENDING_REFRESH
        {
            return false;
        }
        self.request_refresh(pid, crate::attach::monotonic_ns());
        self.refresh_queue.get(&pid).is_some()
    }

    /// Typed loader-attach resolution for `view`: the single predicate
    /// shared by refreshed-export and manifest-getter attach. Counts
    /// attached, non-tombstoned contexts first (ambiguity can never
    /// retry), then admits a retry only for an empty registry with the
    /// typed deferred re-arm mark for exactly this view on its queued
    /// refresh. View-scoped (never pid-only): a mark for another view
    /// sharing the pid does not retry this view.
    pub(super) fn resolve_loader_attach(&self, view: ProcessViewId) -> LoaderAttachResolution {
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
                    .views
                    .iter()
                    .find(|candidate| candidate.id() == view)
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

    /// The attach owner for `view`'s manifest getter hooks: its unique
    /// attached loader context, or — only for a process with no loader
    /// to arm (no `PT_INTERP`: a statically linked program) — a
    /// view-owned id that retires with the view. A dynamically linked
    /// process the scope left unarmed awaits its loader (see
    /// [`GetterOwner::AwaitLoader`]). `Err` carries the typed reason no
    /// owner exists; callers file the matching fixed text, never match it.
    pub(super) fn manifest_getter_context(
        &mut self,
        view: ProcessViewId,
    ) -> Result<GetterOwner, GetterNoOwner> {
        if let Some(context) = self.view_getter_contexts.get(&view) {
            return Ok(GetterOwner::Context(*context));
        }
        let contexts: Vec<_> = self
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
        match contexts.as_slice() {
            [context] => return Ok(GetterOwner::Context(*context)),
            [] => {}
            _ => return Err(GetterNoOwner::NoUniqueContext),
        }
        if self.original_ending(view) {
            return Ok(GetterOwner::Ending);
        }
        let Some(position) = self
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return Ok(GetterOwner::Ending);
        };
        if !self.loader_registry.ids_for_view(view).is_empty() {
            return Err(GetterNoOwner::NoUniqueContext);
        }
        match Self::loader_locator(&self.views[position], &mut self.budget) {
            Ok(None) => {}
            // A dynamically linked program the multi-process scope left
            // unarmed (it owns no provider module): arm its loader on the
            // next scan, which then owns the getter hooks. A refused
            // request stays owed (`request_refresh`).
            Ok(Some(_)) if self.loader_arming_gated(view) => {
                self.getter_loader_views.insert(view);
                let pid = self.views[position].pid();
                self.request_refresh(pid, crate::attach::monotonic_ns());
                return Ok(GetterOwner::AwaitLoader);
            }
            Ok(Some(_)) => {
                return Err(GetterNoOwner::NoUniqueContext);
            }
            Err(_) => {
                return Err(GetterNoOwner::LoaderUnidentifiable);
            }
        }
        let Some(context) = LoaderContextId::view_owned(self.next_view_getter_context) else {
            return Err(GetterNoOwner::IdsExhausted);
        };
        let Some(next) = self.next_view_getter_context.checked_add(1) else {
            return Err(GetterNoOwner::IdsExhausted);
        };
        self.next_view_getter_context = next;
        self.view_getter_contexts.insert(view, context);
        Ok(GetterOwner::Context(context))
    }

    /// Attaches the manifest-located getter hooks for `view`. The getter's
    /// return then publishes its function table through the same record
    /// path a `.dynsym` export uses, so the table's functions are read and
    /// attached at run time; an unreadable table stays a named counted gap
    /// there.
    pub(super) fn attach_manifest_getters(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        if self
            .manifests
            .iter()
            .all(|manifest| manifest.getters.is_empty())
        {
            return (false, true, false, false);
        }
        // A failed orphan detach fails this pass closed, as a retirement's
        // failed detach does.
        let orphans_detached = self.detach_orphaned_getter_contexts(session, additions_allowed);
        // Settled since its last scan: every mapped getter is hooked (or
        // none is mapped). Only a rescan changes that, so no maps read.
        if self.getter_sites_settled.contains(&view) {
            return (false, orphans_detached, false, false);
        }
        let mut outcome = self.attach_manifest_getters_unsettled(view, session, additions_allowed);
        outcome.1 &= orphans_detached;
        if outcome.1 && !outcome.2 {
            self.getter_sites_settled.insert(view);
        }
        outcome
    }

    #[cfg(test)]
    pub(super) fn manifest_getter_context_cached(
        &self,
        view: ProcessViewId,
    ) -> Option<LoaderContextId> {
        self.view_getter_contexts.get(&view).copied()
    }

    /// Detaches the getter owners of views released without retirement;
    /// false when a detach failed (named, and additions closed). A failed
    /// owner is not retried: its bindings retired at release, and a record
    /// its hooks still publish names a view that no longer owns them.
    pub(super) fn detach_orphaned_getter_contexts(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> bool {
        let mut detached = true;
        for context in std::mem::take(&mut self.orphaned_getter_contexts) {
            let (_, detach_failed) = session.detach_dynamic_context(context);
            if detach_failed {
                detached = false;
                *additions_allowed = false;
                self.mark_partial(
                    "live manifest getter detach",
                    "a released view's manifest getter hook detach failed; replacement was blocked for this cycle",
                );
            }
        }
        detached
    }

    /// Faults in the getter site objects' readable, non-executable,
    /// file-backed mappings of `view` before their getter hooks attach.
    /// The getter-return probes read the returned tables with nofault
    /// bounded reads, which fail on pages the target never touched; a
    /// faulting read here makes those pages resident first. Best-effort
    /// only: it never blocks or fails the attach, files no gap of its
    /// own, and its bytes are discarded unread — a page that stays
    /// non-resident still reports through the ordinary bounded-read gap.
    pub(super) fn prefault_manifest_getter_data(
        &mut self,
        view: ProcessViewId,
        sites: &[(PinnedObjectId, u64, String)],
    ) {
        if self.frame_work_exhausted() {
            return;
        }
        let mut objects: Vec<PinnedObjectId> = sites.iter().map(|site| site.0).collect();
        objects.sort();
        objects.dedup();
        if objects.is_empty() {
            return;
        }
        let Some(position) = self
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return;
        };
        if !self.views[position].still_the_same() {
            return;
        }
        let Ok(maps) = Self::read_maps(&self.views[position], &mut self.budget) else {
            return;
        };
        let pid = self.views[position].pid();
        let mut ranges = prefault_getter_ranges(&maps, &objects, &self.pinned);
        ranges.retain(|(start, end, device, inode)| {
            self.budget.charge(1) && prefault_range_proven(pid, *start, *end, *device, *inode)
        });
        if ranges.is_empty() {
            return;
        }
        let plain: Vec<(u64, u64)> = ranges
            .iter()
            .map(|(start, end, _, _)| (*start, *end))
            .collect();
        let Ok(Ok(mem)) = self.views[position]
            .with_filesystem(&mut self.budget, |filesystem, _| {
                Ok(filesystem.open_memory())
            })
        else {
            return;
        };
        let _ = prefault_read_ranges(
            &plain,
            &mut || self.budget.charge(1) && self.budget.check_deadline_now().is_none(),
            &mut |addr, buf| std::os::unix::fs::FileExt::read_at(&mem, buf, addr),
        );
    }

    pub(super) fn attach_manifest_getters_unsettled(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let sites = match self.manifest_getter_sites(view) {
            Ok(sites) => sites,
            // A maps read can fail on a transient budget or read refusal:
            // named, and skipped so the view is requested again.
            Err(error) => {
                self.mark_partial("live manifest getter hook", &error.to_string());
                return (false, false, true, false);
            }
        };
        if sites.is_empty() {
            return (false, true, false, false);
        }
        let aggregate = session.capture_policy().is_aggregate();
        let mut complete = true;
        let sites: Vec<_> = sites
            .into_iter()
            .filter(|(_, _, name)| {
                let interface = self.hooks.abi(name) == Some(HookAbi::Interface);
                if interface && aggregate {
                    complete = false;
                }
                !(interface && aggregate)
            })
            .collect();
        if !complete {
            self.mark_partial(
                "live manifest getter hook",
                "a manifest C_GetInterface getter is not hooked in an aggregate capture; \
                 calls reached only through its table are not counted",
            );
        }
        if sites.is_empty() {
            return (false, complete, false, false);
        }
        let context = match self.manifest_getter_context(view) {
            Ok(GetterOwner::Context(context)) => {
                self.note_loader_context_attached(view, LoaderContextGapSubject::ManifestGetter);
                context
            }
            Ok(GetterOwner::Ending) => {
                self.invalidate_causal_timing();
                return (false, complete, false, false);
            }
            // Skipped, not settled: the requested scan arms the loader and
            // a later pass attaches the getters under it.
            Ok(GetterOwner::AwaitLoader) => return (false, false, true, false),
            Err(GetterNoOwner::NoUniqueContext)
                if matches!(
                    self.resolve_loader_attach(view),
                    LoaderAttachResolution::NoneDeferredRearm
                ) =>
            {
                // Typed deferred re-arm only: empty registry plus the re-arm
                // mark for this view. Ambiguity, non-empty registries and
                // unmarked views file below — never retried.
                return (false, false, true, false);
            }
            Err(GetterNoOwner::NoUniqueContext) => {
                let cause = loader_context_gap_cause(self.resolve_loader_attach(view));
                self.note_loader_context_gap(view, cause, LoaderContextGapSubject::ManifestGetter);
                self.mark_partial(
                    "live manifest getter hook",
                    "a manifest getter's process had no unique attached loader context",
                );
                return (false, false, false, false);
            }
            Err(GetterNoOwner::LoaderUnidentifiable) => {
                self.mark_partial(
                    "live manifest getter hook",
                    "a manifest getter's process loader could not be identified",
                );
                return (false, false, false, false);
            }
            Err(GetterNoOwner::IdsExhausted) => {
                self.mark_partial(
                    "live manifest getter hook",
                    "the manifest getter attach-owner ID space was exhausted",
                );
                return (false, false, false, false);
            }
        };
        self.prefault_manifest_getter_data(view, &sites);
        let pinned = self.pinned.clone();
        let mut collected = CollectedExportWork {
            dynamic: Vec::new(),
            count_only_seeds: Vec::new(),
            required_seed_complete: true,
        };
        for (object, file_offset, name) in sites {
            let (Some(abi), Some(hook_id)) = (self.hooks.abi(&name), self.hooks.id(&name)) else {
                complete = false;
                self.mark_partial(
                    "live manifest getter hook",
                    "a manifest getter named no registered export hook",
                );
                continue;
            };
            let timing_key = pinned.owned_timing_key(object);
            self.push_export_site_work(
                context,
                Some(view),
                &pinned,
                object,
                &timing_key,
                file_offset,
                abi,
                hook_id,
                session,
                false,
                &[],
                &mut collected,
            );
        }
        let (retire, attached_complete, skipped, attached) =
            self.attach_export_work(view, &collected.dynamic, session, additions_allowed);
        if attached && self.startup_views.contains(&view) {
            self.getter_unreturned.insert(view);
        }
        (
            retire,
            complete && attached_complete && collected.required_seed_complete,
            skipped,
            attached,
        )
    }

    pub(super) fn attach_refreshed_module_exports(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let modules: Vec<_> = self
            .modules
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
                    return (false, false, true, false);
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
        let pinned = self.pinned.clone();
        let collected =
            self.collect_dynamic_export_work(*context, &modules, &pinned, session, false, &[]);
        let (retire, complete, skipped, attached) =
            self.attach_export_work(view, &collected.dynamic, session, additions_allowed);
        (
            retire,
            complete && collected.required_seed_complete,
            skipped,
            attached,
        )
    }

    /// Requests every still-current armed view whose export work the attach
    /// skipped, shared by startup and tick attach. The next tick rescans
    /// and re-attaches its exports, retiring its loader context before
    /// arming again — no double-arm, no lost generation (C2). A view whose
    /// manifest getter sites are not settled is requested too, armed or
    /// not: a static program's getter owner is view-owned, so it has no
    /// loader context, and nothing else would revisit it.
    pub(super) fn request_skipped_export_views(&mut self, incomplete: &BTreeSet<ProcessViewId>) {
        let getters_pending = self.getter_manifest_active();
        let pids: Vec<_> = self
            .views
            .iter()
            .filter(|view| {
                incomplete.contains(&view.id())
                    && view.still_the_same()
                    && (!self.loader_registry.ids_for_view(view.id()).is_empty()
                        || (getters_pending && !self.getter_sites_settled.contains(&view.id())))
            })
            .map(ProcessView::pid)
            .collect();
        for pid in pids {
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
    }

    /// Runs the getter pass a loader record scan owed each retained view
    /// (see `getter_pass_owed`), in view order. A spent frame keeps the
    /// rest owed for the next tick.
    pub(super) fn run_owed_getter_passes(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        export_incomplete: &mut BTreeSet<ProcessViewId>,
    ) {
        let owed = std::mem::take(&mut self.getter_pass_owed);
        for view in owed {
            if !self.views.iter().any(|candidate| candidate.id() == view) {
                continue;
            }
            if self.frame_work_exhausted() {
                self.note_frame_deferral();
                self.getter_pass_owed.insert(view);
                continue;
            }
            let outcome = self.attach_manifest_getters(view, session, additions_allowed);
            self.note_export_attach_outcome(
                view,
                outcome,
                pending_views,
                closure,
                export_incomplete,
            );
        }
    }

    /// Attaches every initial view's dynamic exports; returns whether any
    /// hook newly attached (publication detection, not counting coverage).
    /// Stamp candidates are current views outside
    /// `startup_arms_attempted`, the exact set the arm phase presented
    /// (startup arming fills it; the owned prearm records its child):
    /// only they can have skipped their arm, so only they are stamped —
    /// an attempted arm keeps its honest gap.
    pub(super) fn attach_initial_exports(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
    ) -> bool {
        let views: Vec<_> = self.views.iter().map(ProcessView::id).collect();
        let startup: Vec<_> = views
            .iter()
            .copied()
            .filter(|view| !self.owned_run_view(*view))
            .collect();
        self.startup_views.extend(startup);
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
            .views
            .iter()
            .filter(|view| !self.startup_arms_attempted.contains(&view.id()))
            .map(|view| (view.id(), view.pid(), view.uses_pidfd_pin()))
            .collect();
        #[cfg(test)]
        let stamp_stride = self.stamp_stride_for_test.unwrap_or(GRAPH_STRIDE);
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
            self.note_export_attach_outcome(
                view,
                outcome,
                pending_views,
                closure,
                &mut export_incomplete,
            );
        }
        // A generation lost mid-attach closes additions and skips every
        // later view's exports, leaving it armed with hooks absent and its
        // startup attach spent. Request it like the tick path does, so the
        // next tick attaches its exports.
        if !*additions_allowed {
            self.request_skipped_export_views(&export_incomplete);
        }
        attached_any
    }

    /// Stamps the typed deferred re-arm for `view_id` on its queued
    /// refresh entry: export and manifest-getter attach retry (once,
    /// next pass) on exactly this fact, never on mere queue presence.
    /// If the queue refused the request there is no entry to stamp, so
    /// no retry is owed; a view that already left resolves no pid and
    /// stamps nothing. The single stamping site for every deferral.
    pub(super) fn stamp_deferred_rearm(&mut self, view_id: ProcessViewId) {
        let Some(pid) = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view_id)
            .map(ProcessView::pid)
        else {
            return;
        };
        self.request_refresh(pid, crate::attach::monotonic_ns());
        if let Some(request) = self.refresh_queue.get_mut(&pid) {
            request.deferred_rearm = Some(view_id);
        }
    }

    /// Capture end: withdraw pin-omission gaps proven healed. A window
    /// settles only with the typed proof that nothing was lost: a
    /// committed-state observation saw the same planned object
    /// re-pinned with the same identity
    /// after the omission, that identity never wavered, and no
    /// per-module loss surface moved ([`Self::pin_omission_proof`]).
    /// Settled windows leave history losses and plan skips and publish
    /// one proof note each; unproven windows keep their skip and stay
    /// queued. A history entry shared by several windows settles only
    /// when every window proves out. Nothing here reads end-state plan
    /// rows: retired rows leave the live plan while their rendered
    /// history and sticky loss records persist.
    pub(super) fn settle_healed_pin_omissions(&mut self) {
        self.capture_facts
            .observe_pin_rejoins(&self.plan, &self.pinned);
        // Settled after the sweep above, so its stamp never precedes a
        // rejoin the sweep just recorded.
        let settled_ns = crate::attach::monotonic_ns().unwrap_or(0);
        let windows = std::mem::take(&mut self.capture_facts.pin_omission_windows);
        if windows.is_empty() {
            return;
        }
        let mut by_key: BTreeMap<(String, String), Vec<PinOmissionWindow>> = BTreeMap::new();
        for window in windows {
            by_key
                .entry(window.history_key.clone())
                .or_default()
                .push(window);
        }
        for (key, group) in by_key {
            let mut notes = Vec::new();
            let mut healed = true;
            for window in &group {
                match self.pin_omission_proof(window, settled_ns) {
                    Some(note) => notes.push(note),
                    None => {
                        healed = false;
                        break;
                    }
                }
            }
            if !healed {
                self.capture_facts.pin_omission_windows.extend(group);
                continue;
            }
            // Staging is a capture-start transaction, always resolved
            // before the capture runs; at settle only .history holds gaps.
            debug_assert!(self.capture_facts.staged.is_none());
            self.capture_facts.history.losses.remove(&key);
            self.plan.skipped.retain(|skip| scan_gap_key(skip) != key);
            self.capture_facts.settled_pin_omission_notes.extend(notes);
        }
    }

    /// Records that `view`'s attach filed a no-unique-loader-context row,
    /// with the typed cause and the owning subject. A view no retained
    /// allocation backs can never settle, exactly like a quantum deferral.
    pub(super) fn note_loader_context_gap(
        &mut self,
        view: ProcessViewId,
        cause: LoaderContextGapCause,
        subject: LoaderContextGapSubject,
    ) {
        let admission = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::view_admission);
        let Some(admission) = admission else {
            self.loader_context_gap_unsettled.insert(subject);
            return;
        };
        if !self.loader_context_gap_views.iter().any(|owed| {
            owed.view == view
                && owed.admission.same_allocation(&admission)
                && owed.cause == cause
                && owed.subject == subject
        }) {
            self.loader_context_gap_views.push(LoaderContextGapOwed {
                view,
                admission,
                cause,
                subject,
            });
        }
    }

    /// Folds a released view's owed filings into the per-subject unsettled
    /// set: a filed view that left can never settle, so its rows stand.
    /// Id-only match is safe at release: no recycled allocation with this
    /// id can hold entries yet, and the entries leave before the id does.
    pub(super) fn release_loader_context_gaps(&mut self, id: ProcessViewId) {
        let mut folded = Vec::new();
        self.loader_context_gap_views.retain(|owed| {
            if owed.view == id {
                folded.push(owed.subject);
                false
            } else {
                true
            }
        });
        self.loader_context_gap_unsettled.extend(folded);
    }

    /// Capture end: each subject's row is withdrawn only when every view
    /// that filed it for a transient missing context later attached
    /// under a unique context (the row announced a retry that landed).
    /// The withdrawal keeps a typed late-attach row: hooks that attach
    /// late miss the calls made before them, and no timing record spans
    /// that unhooked window (causal timing completes without a first
    /// observation for scan-driven attaches, so the late attach would
    /// otherwise vanish with the row). Ambiguity filings,
    /// still-unattached views, and departed views keep their subject's
    /// row; subjects settle independently. A subject that never filed
    /// keeps nothing: the keep-row files only with a withdrawn row, so
    /// a second settle files nothing more.
    pub(super) fn withdraw_landed_loader_context_gaps(&mut self) {
        let views = &self.views;
        let mut departed = Vec::new();
        self.loader_context_gap_views.retain(|owed| {
            let retained = views.iter().any(|view| {
                view.id() == owed.view && view.view_admission().same_allocation(&owed.admission)
            });
            if !retained {
                departed.push(owed.subject);
            }
            retained
        });
        self.loader_context_gap_unsettled.extend(departed);
        for (subject, record, landed) in [
            (
                LoaderContextGapSubject::Export,
                Skipped {
                    subject: "live export hook".into(),
                    reason: "a refreshed provider had no unique attached loader context".into(),
                },
                Skipped {
                    subject: "live export hook".into(),
                    reason: "a refreshed provider attached late under its loader context; calls made before the attach were not counted".into(),
                },
            ),
            (
                LoaderContextGapSubject::ManifestGetter,
                Skipped {
                    subject: "live manifest getter hook".into(),
                    reason: "a manifest getter's process had no unique attached loader context"
                        .into(),
                },
                Skipped {
                    subject: "live manifest getter hook".into(),
                    reason: "a manifest getter's process attached late under its loader context; calls made before the attach were not counted".into(),
                },
            ),
        ] {
            if self.loader_context_gap_unsettled.contains(&subject)
                || self
                    .loader_context_gap_views
                    .iter()
                    .any(|owed| owed.subject == subject)
            {
                continue;
            }
            let filed = self.counters.object_skips.contains(&record)
                || self.plan.skipped.contains(&record)
                || self
                    .capture_facts
                    .visible_history()
                    .losses
                    .contains_key(&scan_gap_key(&record));
            self.counters.object_skips.retain(|skip| *skip != record);
            self.plan.skipped.retain(|skip| *skip != record);
            for input in self.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .remove(&scan_gap_key(&record));
            if !filed {
                continue;
            }
            // The retry landed late: disclose the unhooked window it
            // left. Filed directly into the live stores (settle runs
            // after the last fold, so no later merge carries it) and
            // deduplicated, like `mark_partial`.
            attribution::note(&landed);
            if !self.counters.object_skips.contains(&landed) {
                self.counters.object_skips.push(landed.clone());
            }
            if !self.plan.skipped.contains(&landed) {
                self.plan.skipped.push(landed.clone());
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .entry(scan_gap_key(&landed))
                .or_insert(landed);
        }
    }

    /// Detaches the view-owned manifest getter hooks of a retiring view.
    /// They have no loader ordering to drain: a getter record still queued
    /// for the gone process is rejected with its own named loss.
    pub(super) fn retire_view_getter_context(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        closure: &mut PauseClosure,
    ) {
        self.getter_sites_settled.remove(&view);
        self.note_getter_unreturned(view);
        let Some(context) = self.view_getter_contexts.remove(&view) else {
            return;
        };
        let (_, detach_failed) = session.detach_dynamic_context(context);
        self.retire_context_bindings(context);
        if detach_failed {
            closure.fail();
            *additions_allowed = false;
            self.mark_partial(
                "live manifest getter detach",
                "a manifest getter hook detach failed; replacement was blocked for this cycle",
            );
        }
    }

    /// A getter (or export) return for `pid`: its startup views fetched a
    /// table the observer reads from now on.
    pub(super) fn note_getter_return(&mut self, pid: u32) {
        if self.getter_unreturned.is_empty() {
            return;
        }
        for view in self.views.iter().filter(|view| view.pid() == pid) {
            self.getter_unreturned.remove(&view.id());
        }
    }

    /// Whether `context` is the live attach owner of `view`'s export
    /// hooks: a retained untombstoned loader context of that view, or the
    /// view's own manifest getter owner.
    pub(super) fn export_context_owns_view(
        &self,
        context: LoaderContextId,
        view: ProcessViewId,
    ) -> bool {
        self.view_getter_contexts.get(&view) == Some(&context)
            || self.loader_registry.context(context).is_some_and(|loader| {
                loader.spec.view == view && !self.loader_registry.is_tombstoned(context)
            })
    }
}

#[cfg(test)]
impl Engine {
    /// One retained live view for `pid` plus one attached loader context whose
    /// view is already queued for retirement, i.e. the state a terminal drain
    /// starts from.
    pub(crate) fn retiring_loader_context(pid: u32) -> (Self, LoaderContextId) {
        use p11scope_manifest::elf::SymbolFact;

        let view = ProcessView::open(ProcessViewId(0), pid).expect("a live process view");
        let view_id = view.id();
        let mut engine = Self::empty();
        engine.scope = Scope::Pid(pid);
        engine.views.push(view);
        engine.next_view_id = 1;
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: view_id,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("a preflighted loader context");
        let context = engine
            .loader_registry
            .prepare(prepared)
            .expect("a prepared loader context");
        engine
            .loader_registry
            .mark_attached(context)
            .expect("an attached loader context");
        engine
            .retirement_intents
            .insert(view_id, RetirementCause::ExecRefresh);
        (engine, context)
    }

    pub(crate) fn tombstone_loader_context_for_test(&mut self, owner: LoaderContextId) {
        self.loader_registry.tombstone(owner).unwrap();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LoaderAggregateKey {
    Unbound,
    Bound(PinnedTimingKey),
    BoundUnkeyed(LoaderContextId),
}

impl Ord for LoaderAggregateKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;

        match (self, other) {
            (Self::Unbound, Self::Unbound) => Ordering::Equal,
            (Self::Unbound, _) => Ordering::Less,
            (_, Self::Unbound) => Ordering::Greater,
            (Self::Bound(left), Self::Bound(right)) => left.cmp(right),
            (Self::Bound(_), Self::BoundUnkeyed(_)) => Ordering::Less,
            (Self::BoundUnkeyed(_), Self::Bound(_)) => Ordering::Greater,
            (Self::BoundUnkeyed(left), Self::BoundUnkeyed(right)) => left.get().cmp(&right.get()),
        }
    }
}

impl PartialOrd for LoaderAggregateKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One exact live-loader context, classified. `bound` is the §9.2 strategy
/// (`debug_state_every_hit` when the exact `_dl_debug_state` context was
/// armed, `unavailable` otherwise); `initial_set` selects which of the two
/// timing groups it counts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LoaderContextClass {
    pub(super) bound: bool,
    pub(super) initial_set: bool,
}

/// Equality of two names (§8.3): length first, then a same-address
/// shortcut (one pointer comparison instead of a memcmp), then content.
/// Same address plus same length means the same live bytes. Exactly
/// `str` equality.
pub(super) fn decoded_name_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_ptr() == right.as_ptr() || left == right
}

/// Order of two names (§8.3): same-address names compare equal by
/// pointer instead of memcmp; everything else compares by content.
/// Exactly `str` order.
pub(super) fn decoded_name_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        return std::cmp::Ordering::Equal;
    }
    left.cmp(right)
}

/// Order of two shared opened identities (§8.3): the same allocation
/// compares equal without walking its content. Exactly the content
/// order otherwise.
pub(super) fn shared_key_cmp(
    left: &Arc<PinnedTimingKey>,
    right: &Arc<PinnedTimingKey>,
) -> std::cmp::Ordering {
    if Arc::ptr_eq(left, right) {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of two static function names (§8.3): the same static compares
/// equal by pointer instead of memcmp. Exactly `str` order otherwise.
pub(super) fn static_name_cmp(left: &'static str, right: &'static str) -> std::cmp::Ordering {
    if left.as_ptr() == right.as_ptr() && left.len() == right.len() {
        std::cmp::Ordering::Equal
    } else {
        left.cmp(right)
    }
}

/// Order of one decoded-target key (§8.3): static-name order, then
/// shared-key order, then offset. Exactly the tuple order; shared by
/// the occurrence sort and its run detection so grouping matches.
pub(super) fn decoded_target_key_cmp(
    left: &(&'static str, Arc<PinnedTimingKey>, u64),
    right: &(&'static str, Arc<PinnedTimingKey>, u64),
) -> std::cmp::Ordering {
    static_name_cmp(left.0, right.0)
        .then_with(|| shared_key_cmp(&left.1, &right.1))
        .then_with(|| left.2.cmp(&right.2))
}

/// Whether `manifest` locates a `C_GetInterface` getter inside exactly
/// `object`: the export fact belongs to the getter's own resolved object,
/// never to a provider whose getter lives elsewhere.
pub(super) fn locates_interface_getter_in(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    object: PinnedObjectId,
) -> bool {
    manifest.getters.iter().any(|getter| {
        getter.name == "C_GetInterface"
            && matches!(getter.resolution, Resolution::Resolved { object: id, .. }
                if capture_manifest_object_key(manifest, id)
                    .and_then(|(key, path)| pinned.id_for_manifest(key, path))
                    == Some(object))
    })
}

/// The exact target a manifest function resolves to, in the identity the scan
/// records its decoded entries under. `None` for every record the scan cannot
/// have decoded the same target for: an unresolved pointer, or an object with
/// no comparable pinned identity — the cases `manifest_function_skip` reports.
pub(super) fn manifest_function_target(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    resolution: &Resolution,
) -> Option<(PinnedTimingKey, u64)> {
    let Resolution::Resolved {
        object,
        file_offset,
    } = resolution
    else {
        return None;
    };
    let (key, path) = capture_manifest_object_key(manifest, *object)?;
    let id = pinned.id_for_manifest(key, path)?;
    Some((pinned.owned_timing_key(id)?, *file_offset))
}

pub(super) fn manifest_function_skip(
    manifest: &Manifest,
    pinned: &PinnedObjects,
    name: &str,
    resolution: &Resolution,
) -> Option<Skipped> {
    let reason = match resolution {
        Resolution::Resolved { object, .. } => {
            let Some((key, path)) = capture_manifest_object_key(manifest, *object) else {
                return Some(Skipped {
                    subject: name.into(),
                    reason: if manifest.objects.iter().any(|record| record.id == *object) {
                        format!("object id {object} has no provenance record")
                    } else {
                        format!("object id {object} missing from manifest")
                    },
                });
            };
            if pinned.id_for_manifest(key, path).is_some() {
                return None;
            }
            format!("object id {object} has no comparable pinned identity")
        }
        Resolution::NullPointer => "null pointer".into(),
        Resolution::NonFileBacked => "non-file-backed".into(),
        Resolution::Unmapped => "unmapped".into(),
        Resolution::UnusableFile { reason, .. } => reason.clone(),
    };
    Some(Skipped {
        subject: name.into(),
        reason,
    })
}

/// Who owns a view's manifest getter hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GetterOwner {
    /// The view's unique attached loader context, or its view-owned id.
    Context(LoaderContextId),
    /// The group is ending: no hook is needed.
    Ending,
    /// A gated dynamic view: its loader arms on the requested next scan.
    AwaitLoader,
}

/// One owed no-context filing: the view allocation that filed, why, and
/// which row it owns. A reused numeric id never matches another
/// generation's allocation.
#[derive(Clone)]
pub(super) struct LoaderContextGapOwed {
    pub(super) view: ProcessViewId,
    pub(super) admission: ViewAdmission,
    pub(super) cause: LoaderContextGapCause,
    pub(super) subject: LoaderContextGapSubject,
}

/// The settlement cause for a filing resolution. Only a missing context
/// may later settle; every other resolution (ambiguity today, any
/// future filing variant) stays permanent (fail-closed).
pub(super) fn loader_context_gap_cause(
    resolution: LoaderAttachResolution,
) -> LoaderContextGapCause {
    match resolution {
        LoaderAttachResolution::NoneNoContext => LoaderContextGapCause::MissingContext,
        _ => LoaderContextGapCause::Ambiguous,
    }
}

/// Why a view has no manifest getter owner (typed so callers never match
/// the filing text to decide retry vs file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GetterNoOwner {
    /// Zero or ambiguous attached contexts (see [`LoaderAttachResolution`]).
    NoUniqueContext,
    /// The loader could not be identified from maps/exe.
    LoaderUnidentifiable,
    /// The view-owned attach-owner ID space was exhausted.
    IdsExhausted,
}

/// Typed loader-attach resolution for one view (fail-closed): the single
/// decision shared by refreshed-export and manifest-getter attach, so the
/// two sites cannot diverge. Only [`LoaderAttachResolution::NoneDeferredRearm`]
/// may retry, and only while its typed re-arm mark is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoaderAttachResolution {
    /// Exactly one attached, non-tombstoned loader context: attach under it.
    Unique(LoaderContextId),
    /// Registry empty for the view and its queued refresh carries the typed
    /// deferred re-arm mark for this view: the re-arm resolves it next pass.
    NoneDeferredRearm,
    /// No attached context and no deferred re-arm owed (registry empty
    /// without a mark, or non-empty with none attached): file the gap.
    NoneNoContext,
    /// Two or more attached contexts with `n` counted: ambiguous, file.
    Ambiguous(usize),
}

pub(super) struct CollectedExportWork {
    pub(super) dynamic: Vec<DynamicExportWork>,
    pub(super) count_only_seeds: Vec<CountOnlySeedWork>,
    pub(super) required_seed_complete: bool,
}

pub(super) fn interface_list_is_truncated(record: &DiscoveryRecord) -> bool {
    record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
        && record.interface_index == 0
        && record.announced_count > u32::from(DISCOVERY_INTERFACES)
}

/// Lowers one already-decoded export record through the same table-layout and
/// mapping authority as the memory scanner. Runtime addresses and custom hook
/// names remain private inputs to the candidate transaction.
pub(super) fn lower_export_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
        return Err("selection record reached export lowering".into());
    }
    lower_publication_record(view, maps, hooks, record, budget, None)
}

/// The readable, non-executable, file-backed ranges of `maps` whose
/// object key matches one of `objects` in `pinned`, in maps order, each
/// with the maps-rendered device and inode a later custody proof checks.
pub(super) fn prefault_getter_ranges(
    maps: &[MapEntry],
    objects: &[PinnedObjectId],
    pinned: &PinnedObjects,
) -> Vec<(u64, u64, Device, u64)> {
    maps.iter()
        .filter(|entry| {
            entry.permissions[0] == b'r'
                && entry.permissions[2] != b'x'
                && entry.inode != 0
                && entry.end > entry.start
        })
        .filter(|entry| {
            objects.iter().any(|object| {
                pinned.object_matches_key(
                    *object,
                    entry.device.major,
                    entry.device.minor,
                    entry.inode,
                )
            })
        })
        .map(|entry| (entry.start, entry.end, entry.device, entry.inode))
        .collect()
}

/// Custody for one prefault range: the live `map_files` entry for the
/// exact address span still names the mapped file the maps snapshot
/// showed. A mismatch or an unreadable entry skips the range — the
/// prefault is best-effort, so skipping is the safe direction.
fn prefault_range_proven(pid: u32, start: u64, end: u64, device: Device, inode: u64) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let path = format!("/proc/{pid}/map_files/{start:x}-{end:x}");
    let Ok(metadata) = std::fs::metadata(&path) else {
        return false;
    };
    metadata.ino() == inode && Device::from_kdev(metadata.dev()) == device
}

/// Reads every range in `CHUNK`-sized pieces through `read`, charging
/// one work unit per piece through `charge` before the read. Stops the
/// whole pass when the charge is spent; a failed or empty read ends
/// only its range. Returns the bytes attempted.
pub(super) fn prefault_read_ranges(
    ranges: &[(u64, u64)],
    charge: &mut dyn FnMut() -> bool,
    read: &mut dyn FnMut(u64, &mut [u8]) -> std::io::Result<usize>,
) -> usize {
    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let mut buf = vec![0u8; CHUNK];
    for &(start, end) in ranges {
        let mut addr = start;
        while addr < end {
            if !charge() {
                return total;
            }
            let want = usize::try_from((end - addr).min(CHUNK as u64)).unwrap_or(CHUNK);
            match read(addr, &mut buf[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n;
                    addr += n as u64;
                }
            }
        }
    }
    total
}
