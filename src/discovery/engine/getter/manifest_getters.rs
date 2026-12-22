//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/getter.rs

use super::*;

impl Engine {
    /// The getters every accepted manifest located (`getters[]`) whose
    /// exact pinned object `view` maps executable, as
    /// `(object, file_offset, name)`. A manifest getter names code by file
    /// offset in one pinned file, so it applies to any process mapping
    /// that file: a statically linked program that exports nothing too.
    pub(in crate::discovery::engine) fn manifest_getter_sites(
        &mut self,
        view: ProcessViewId,
    ) -> Result<Vec<(PinnedObjectId, u64, String)>> {
        let mut sites = Vec::new();
        for manifest in &self.inputs.manifests {
            for getter in &manifest.getters {
                let Resolution::Resolved {
                    object,
                    file_offset,
                } = &getter.resolution
                else {
                    continue;
                };
                let Some(id) = capture_manifest_object_key(manifest, *object)
                    .and_then(|(key, path)| self.publish.pinned.id_for_manifest(key, path))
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
            .view_table
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return Ok(Vec::new());
        };
        let maps = Self::read_maps(&self.view_table.views[position], &mut self.budget)?;
        let mapped: BTreeSet<ObjectKey> = maps
            .iter()
            .filter(|mapping| mapping.permissions[2] == b'x')
            .map(ObjectKey::of)
            .collect();
        // Both pin domains count: the held fd's key and the kernel's own
        // maps rendering of it (they differ on Btrfs and old overlays).
        sites.retain(|(id, _, _)| {
            mapped.iter().any(|key| {
                self.publish.pinned.object_matches_key(
                    *id,
                    key.device.major,
                    key.device.minor,
                    key.inode,
                )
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
    pub(in crate::discovery::engine) fn stamp_skipped_arm_marks(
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
                self.getter.stamp_units_spent_for_test += cost as u64;
            }
            if self.loader_registry.has_context_for_view(view_id) {
                continue;
            }
            let live = self
                .view_table
                .views
                .iter()
                .find(|candidate| candidate.id() == view_id)
                .is_some_and(|view| view.still_the_same());
            if !live {
                continue;
            }
            if !self
                .publish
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
    pub(in crate::discovery::engine) fn queue_stamp_redrive(&mut self, pid: u32) -> bool {
        if self.refresh_queue.get(&pid).is_none() && self.refresh_queue.len() >= MAX_PENDING_REFRESH
        {
            return false;
        }
        self.request_refresh(pid, crate::attach::monotonic_ns());
        self.refresh_queue.get(&pid).is_some()
    }

    /// The attach owner for `view`'s manifest getter hooks: its unique
    /// attached loader context, or — only for a process with no loader
    /// to arm (no `PT_INTERP`: a statically linked program) — a
    /// view-owned id that retires with the view. A dynamically linked
    /// process the scope left unarmed awaits its loader (see
    /// [`GetterOwner::AwaitLoader`]). `Err` carries the typed reason no
    /// owner exists; callers file the matching fixed text, never match it.
    pub(in crate::discovery::engine) fn manifest_getter_context(
        &mut self,
        view: ProcessViewId,
    ) -> Result<GetterOwner, GetterNoOwner> {
        if let Some(context) = self.getter.view_getter_contexts.get(&view) {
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
            .view_table
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return Ok(GetterOwner::Ending);
        };
        if !self.loader_registry.ids_for_view(view).is_empty() {
            return Err(GetterNoOwner::NoUniqueContext);
        }
        match Self::loader_locator(&self.view_table.views[position], &mut self.budget) {
            Ok(None) => {}
            // A dynamically linked program the multi-process scope left
            // unarmed (it owns no provider module): arm its loader on the
            // next scan, which then owns the getter hooks. A refused
            // request stays owed (`request_refresh`).
            Ok(Some(_)) if self.loader_arming_gated(view) => {
                self.getter.getter_loader_views.insert(view);
                let pid = self.view_table.views[position].pid();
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
        let Some(context) = LoaderContextId::view_owned(self.getter.next_view_getter_context)
        else {
            return Err(GetterNoOwner::IdsExhausted);
        };
        let Some(next) = self.getter.next_view_getter_context.checked_add(1) else {
            return Err(GetterNoOwner::IdsExhausted);
        };
        self.getter.next_view_getter_context = next;
        self.getter.view_getter_contexts.insert(view, context);
        Ok(GetterOwner::Context(context))
    }

    /// Attaches the manifest-located getter hooks for `view`. The getter's
    /// return then publishes its function table through the same record
    /// path a `.dynsym` export uses, so the table's functions are read and
    /// attached at run time; an unreadable table stays a named counted gap
    /// there.
    pub(in crate::discovery::engine) fn attach_manifest_getters(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        if self
            .inputs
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
        if self.getter.getter_sites_settled.contains(&view) {
            return (false, orphans_detached, false, false);
        }
        let mut outcome = self.attach_manifest_getters_unsettled(view, session, additions_allowed);
        outcome.1 &= orphans_detached;
        if outcome.1 && !outcome.2 {
            self.getter.getter_sites_settled.insert(view);
        }
        outcome
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn manifest_getter_context_cached(
        &self,
        view: ProcessViewId,
    ) -> Option<LoaderContextId> {
        self.getter.view_getter_contexts.get(&view).copied()
    }

    /// Detaches the getter owners of views released without retirement;
    /// false when a detach failed (named, and additions closed). A failed
    /// owner is not retried: its bindings retired at release, and a record
    /// its hooks still publish names a view that no longer owns them.
    pub(in crate::discovery::engine) fn detach_orphaned_getter_contexts(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> bool {
        let mut detached = true;
        for context in std::mem::take(&mut self.getter.orphaned_getter_contexts) {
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

    pub(in crate::discovery::engine) fn attach_manifest_getters_unsettled(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let sites = match super::resume_arm::getter_maps_read(self.manifest_getter_sites(view)) {
            Ok(sites) => sites,
            // A maps read can fail on a transient budget or read refusal:
            // named, and skipped so the view is requested again.
            Err(error) => {
                self.mark_partial("live manifest getter hook", &error.to_string());
                return self.skip_unlisted_exports(
                    view,
                    ExportKind::ManifestGetter,
                    *additions_allowed,
                );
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
                let interface = self.inputs.hooks.abi(name) == Some(HookAbi::Interface);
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
            Ok(GetterOwner::AwaitLoader) => {
                return self.skip_unlisted_exports(
                    view,
                    ExportKind::ManifestGetter,
                    *additions_allowed,
                );
            }
            Err(GetterNoOwner::NoUniqueContext)
                if matches!(
                    self.resolve_loader_attach(view),
                    LoaderAttachResolution::NoneDeferredRearm
                ) =>
            {
                // Typed deferred re-arm only: empty registry plus the re-arm
                // mark for this view. Ambiguity, non-empty registries and
                // unmarked views file below — never retried.
                return self.skip_unlisted_exports(
                    view,
                    ExportKind::ManifestGetter,
                    *additions_allowed,
                );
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
        let pinned = self.publish.pinned.clone();
        let mut collected = CollectedExportWork {
            dynamic: Vec::new(),
            count_only_seeds: Vec::new(),
            required_seed_complete: true,
        };
        for (object, file_offset, name) in sites {
            let (Some(abi), Some(hook_id)) =
                (self.inputs.hooks.abi(&name), self.inputs.hooks.id(&name))
            else {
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
        let (retire, attached_complete, skipped, attached) = self.attach_export_work(
            view,
            &collected.dynamic,
            ExportPass::View(ExportKind::ManifestGetter),
            session,
            additions_allowed,
        );
        if attached && self.getter.startup_views.contains(&view) {
            self.getter.getter_unreturned.insert(view);
        }
        (
            retire,
            complete && attached_complete && collected.required_seed_complete,
            skipped,
            attached,
        )
    }

    /// Runs the getter pass a loader record scan owed each retained view
    /// (see `getter_pass_owed`), in view order. A spent frame keeps the
    /// rest owed for the next tick.
    pub(in crate::discovery::engine) fn run_owed_getter_passes(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        export_incomplete: &mut BTreeSet<ProcessViewId>,
    ) {
        let owed = std::mem::take(&mut self.getter.getter_pass_owed);
        for view in owed {
            if !self
                .view_table
                .views
                .iter()
                .any(|candidate| candidate.id() == view)
            {
                continue;
            }
            if self.frame_work_exhausted() {
                self.note_frame_deferral();
                self.getter.getter_pass_owed.insert(view);
                continue;
            }
            let outcome = self.attach_manifest_getters(view, session, additions_allowed);
            if !outcome.2 {
                self.attach_debt
                    .note_listed(view, ExportKind::ManifestGetter);
            }
            self.book_export_attach(
                view,
                outcome,
                *additions_allowed,
                pending_views,
                closure,
                export_incomplete,
            );
        }
    }

    /// Stamps the typed deferred re-arm for `view_id` on its queued
    /// refresh entry: export and manifest-getter attach retry (once,
    /// next pass) on exactly this fact, never on mere queue presence.
    /// If the queue refused the request there is no entry to stamp, so
    /// no retry is owed; a view that already left resolves no pid and
    /// stamps nothing. The single stamping site for every deferral.
    pub(in crate::discovery::engine) fn stamp_deferred_rearm(&mut self, view_id: ProcessViewId) {
        let Some(pid) = self
            .view_table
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
    pub(in crate::discovery::engine) fn settle_healed_pin_omissions(&mut self) {
        self.publish
            .capture_facts
            .observe_pin_rejoins(&self.publish.plan, &self.publish.pinned);
        // Settled after the sweep above, so its stamp never precedes a
        // rejoin the sweep just recorded.
        let settled_ns = crate::attach::monotonic_ns().unwrap_or(0);
        let windows = std::mem::take(&mut self.publish.capture_facts.pin_omission_windows);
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
                self.publish
                    .capture_facts
                    .pin_omission_windows
                    .extend(group);
                continue;
            }
            // Staging is a capture-start transaction, always resolved
            // before the capture runs; at settle only .history holds gaps.
            debug_assert!(self.publish.capture_facts.staged.is_none());
            self.publish.capture_facts.history.losses.remove(&key);
            self.publish
                .plan
                .skipped
                .retain(|skip| scan_gap_key(skip) != key);
            self.publish
                .capture_facts
                .settled_pin_omission_notes
                .extend(notes);
        }
    }

    /// Detaches the view-owned manifest getter hooks of a retiring view.
    /// They have no loader ordering to drain: a getter record still queued
    /// for the gone process is rejected with its own named loss.
    pub(in crate::discovery::engine) fn retire_view_getter_context(
        &mut self,
        view: ProcessViewId,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        closure: &mut PauseClosure,
    ) {
        self.getter.getter_sites_settled.remove(&view);
        self.note_getter_unreturned(view);
        let Some(context) = self.getter.view_getter_contexts.remove(&view) else {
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
    pub(in crate::discovery::engine) fn note_getter_return(&mut self, pid: u32) {
        if self.getter.getter_unreturned.is_empty() {
            return;
        }
        for view in self
            .view_table
            .views
            .iter()
            .filter(|view| view.pid() == pid)
        {
            self.getter.getter_unreturned.remove(&view.id());
        }
    }
}
