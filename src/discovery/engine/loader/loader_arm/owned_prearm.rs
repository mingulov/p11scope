//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn arm_owned_loader_before_release(
        &mut self,
        child: &OwnedChild,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<OwnedLoaderPrearmOutcome> {
        if self.module_only_active() {
            // Module-only skips initial-set loader arming entirely: no
            // PT_INTERP pin, no loader context, no settlement scan. The
            // armed pins release the child on their own proof.
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        }
        // May mutate loader contexts below; selection retainment re-derives.
        self.publish.note_plan_moved();
        let Some(prepared_executable) = child.prepared_executable() else {
            // TODO(P2): the architecture packet owns the bounded resolve
            // (header + program-table + interpreter reads); until it lands,
            // size declines fall back to ordinary live discovery here.
            // Name the size decline truthfully instead of the generic
            // non-ELF text.
            let reason = if child.launch_exceeds_snapshot_cap() {
                "the run target exceeded the 256 MiB launch snapshot cap; pre-exec loader arming declined"
            } else {
                "the run target was not a revalidated direct ELF with one absolute PT_INTERP"
            };
            self.mark_partial("owned initial-set discovery", reason);
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        crate::scope::scope_names_child(self.inputs.scope(), child.pid()).map_err(|error| {
            anyhow!("the retained Engine scope did not name the owned child exactly: {error:#}")
        })?;
        let Some(position) = self.view_table.views().iter().position(|view| {
            view.pid() == child.pid() && view.still_the_same() && child.pin().still_the_same()
        }) else {
            bail!("the owned child generation was not retained behind its pre-exec barrier");
        };
        if !prepared_executable.unchanged()? {
            bail!("the intended executable or PT_INTERP changed before pre-exec loader attachment");
        }

        let view_id = self.view_table.views()[position].id();
        let loader_identity = preexec_object_key(
            &self.view_table.views()[position],
            prepared_executable.interpreter_file(),
            &mut self.budget,
        )
        .map_err(anyhow::Error::msg)?;
        let loader_module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view_id,
            mount_namespace: self.view_table.views()[position].mount_namespace(),
            key: loader_identity,
            path: prepared_executable.interpreter().display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let pin_start = crate::attach::monotonic_ns();
        let pinned = pin_scanned_view_objects_with_table(
            &self.view_table.views()[position],
            std::slice::from_ref(&loader_module),
            &mut self.budget,
            None,
            self.handles.filer(),
            DeferredReason::Live,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_owned_loader",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        let (loader_pins, skipped) = pinned.map_err(anyhow::Error::msg)?;
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let Some(local_loader) =
            loader_pins.id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        else {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP could not be pinned through the owned child root",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        let loader_file = loader_pins
            .file_for(local_loader)
            .expect("the just-pinned pre-exec loader has its retained file");
        let read = read_steady(&loader_file, |_| {
            read_elf_snapshot(&loader_file, &mut self.budget)
        });
        let (loader_snapshot, _) = match read {
            // The program can still run and be found like any other.
            Err(reason) if reason == CHANGED_AT_EVERY_READ => {
                self.mark_partial("owned initial-set discovery", &reason);
                return Ok(OwnedLoaderPrearmOutcome::Unavailable);
            }
            read => read.map_err(anyhow::Error::msg)?,
        };
        if loader_snapshot.abi() != prepared_executable.abi() {
            bail!("the owned executable and PT_INTERP have different target ABIs");
        }
        let Some(hook) = loader_snapshot
            .defined_symbol("_dl_debug_state")
            .map_err(anyhow::Error::msg)?
            .filter(|hook| loader_snapshot.is_executable_offset(hook.file_offset))
        else {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP had no executable _dl_debug_state definition",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        };
        let state_address = loader_state_address(&loader_snapshot).map_err(anyhow::Error::msg)?;
        let (candidate, loader) =
            self.loader_candidate(view_id, &loader_module, &loader_pins, local_loader, skipped)?;
        let Some(loader) = loader else {
            bail!("the exact PT_INTERP lost canonical identity before pre-exec attachment");
        };
        let prepared_context = match self.loader_registry.preflight(LoaderContextSpec {
            view: view_id,
            loader,
            mapping: None,
            hook,
            state_address,
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.loader_registry.record_preflight_failure();
                self.mark_partial("owned initial-set discovery", &error);
                return Ok(OwnedLoaderPrearmOutcome::Unavailable);
            }
        };
        let cookie = prepared_context.cookie();
        let outcome = self.apply_candidate(session, candidate, additions_allowed, false, &[])?;
        self.queue_apply_outcome(&outcome, pending_views);
        if !outcome.stale_views.is_empty() {
            bail!("the owned child generation changed before pre-exec loader attachment");
        }
        if !outcome.accepted() || !*additions_allowed {
            self.mark_partial(
                "owned initial-set discovery",
                "the exact PT_INTERP identity could not be committed before barrier release",
            );
            return Ok(OwnedLoaderPrearmOutcome::Unavailable);
        }
        let context = self
            .loader_registry
            .prepare(prepared_context)
            .map_err(anyhow::Error::msg)?;
        let attach_owned_prearm_start = crate::attach::monotonic_ns();
        let attach = generation_checked_mutation(
            || {
                // Loader-scoped (the executable has its own unchanged
                // check above): only this loader's pin gates its prearm.
                self.view_table.views()[position].still_the_same()
                    && child.pin().still_the_same()
                    && prepared_executable.unchanged().unwrap_or(false)
                    && self
                        .publish
                        .pinned()
                        .check_object_unchanged(loader)
                        .unwrap_or(false)
            },
            || {
                session.attach_dynamic_loader(
                    context,
                    child.pid(),
                    loader,
                    hook.file_offset,
                    cookie,
                    self.publish.pinned(),
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "attach_owned_prearm_loader",
            attach_owned_prearm_start,
            crate::attach::monotonic_ns(),
        );
        match classify_owned_prearm_attach(attach) {
            OwnedPrearmAttachDisposition::Attached => {
                if let Err(error) = self.loader_registry.mark_attached(context) {
                    return self.fail_owned_prearm_attachment(
                        context,
                        false,
                        session,
                        pending_views,
                        format!("loader registry mark-attached failed: {error}"),
                    );
                }
                self.owned_run.expect_initial_exec(view_id, context);
                Ok(OwnedLoaderPrearmOutcome::Armed)
            }
            OwnedPrearmAttachDisposition::Unavailable { reason } => {
                let mut errors = Vec::new();
                if let Err(error) = self.loader_registry.cancel_prepared(context) {
                    errors.push(error);
                } else if let Err(error) = self.loader_registry.remove(context) {
                    errors.push(error);
                }
                if !errors.is_empty() {
                    errors.insert(0, format!("ordinary loader attach failed: {reason}"));
                    bail!(errors.join("; "));
                }
                self.mark_partial(
                    "owned initial-set discovery",
                    "the exact PT_INTERP loader hook was unavailable before barrier release",
                );
                Ok(OwnedLoaderPrearmOutcome::Unavailable)
            }
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists,
                reason,
            } => {
                if producer_exists {
                    let registry_attached = match self.loader_registry.mark_attached(context) {
                        Ok(()) => true,
                        Err(error) => {
                            return self.fail_owned_prearm_attachment(
                                context,
                                false,
                                session,
                                pending_views,
                                format!("{reason}; loader registry mark-attached failed: {error}"),
                            );
                        }
                    };
                    self.fail_owned_prearm_attachment(
                        context,
                        registry_attached,
                        session,
                        pending_views,
                        reason,
                    )
                } else {
                    let mut errors = vec![reason];
                    if let Err(error) = self.loader_registry.cancel_prepared(context) {
                        errors.push(error);
                    } else if let Err(error) = self.loader_registry.remove(context) {
                        errors.push(error);
                    }
                    bail!(errors.join("; "))
                }
            }
        }
    }

    pub(in crate::discovery::engine) fn fail_owned_prearm_attachment(
        &mut self,
        context: LoaderContextId,
        registry_attached: bool,
        session: &mut dyn EngineSession,
        pending_views: &mut PendingViewRetirements,
        initiating_error: String,
    ) -> Result<OwnedLoaderPrearmOutcome> {
        // May mutate loader contexts below; selection retainment re-derives.
        self.publish.note_plan_moved();
        let mut errors = vec![initiating_error];
        let detach_dynamic_start = crate::attach::monotonic_ns();
        let (terminal_exports, detach_failed) = session.detach_dynamic_context(context);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_dynamic_context",
            detach_dynamic_start,
            crate::attach::monotonic_ns(),
        );
        if detach_failed {
            errors.push("dynamic loader detach failed".into());
        }
        let mut complete = true;
        let mut unvalidated_records = 0;
        // The post-detach pull shares the allowance with everything staged
        // and held: at zero room it reports capacity-blocked (an incomplete
        // drain the journal continuation retries) instead of over-admitting.
        let prearm_budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let drained = begin_owned_prearm_retirement_with(
            &mut self.loader_registry,
            context,
            registry_attached,
            &mut errors,
            || match Self::nested_pull_capped(session, &prearm_budget) {
                // The prefix is already off the ring: retain it incomplete for
                // the shared continuation instead of losing it with the drain.
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    complete = false;
                    unvalidated_records = incomplete.unvalidated_records;
                    Ok((incomplete.records, incomplete.malformed))
                }
                drained => drained,
            },
        );
        self.account_unvalidated_discovery(unvalidated_records);
        if !complete {
            errors.push(
                "post-detach discovery drain was incomplete; its exact prefix is retained".into(),
            );
        }
        // This terminal cleanup uses the same authority batch and one-retry
        // predispatch journal as every other terminal detach route; it never
        // dispatches after a failed post-detach counter snapshot.
        match self.open_terminal_journal(context, terminal_exports) {
            Ok(()) => {
                if let Some((records, malformed)) = drained {
                    if malformed != 0 {
                        errors.push("malformed discovery record during pre-arm retirement".into());
                    }
                    self.retain_terminal_batch(records, complete, malformed)?;
                }
                let mut no_additions = false;
                let mut closure = PauseClosure::new(false);
                if let Err(error) = self.dispatch_terminal_batch(
                    session,
                    &mut no_additions,
                    pending_views,
                    &mut closure,
                ) {
                    errors.push(format!("pre-arm retirement accounting failed: {error:#}"));
                }
            }
            Err(error) => {
                errors.push(error.to_string());
                if let Err(error) = self.loader_registry.remove(context) {
                    errors.push(error);
                }
            }
        }
        bail!(errors.join("; "))
    }

    /// The capacity refusal when the owned-child reserve holds the
    /// remaining loader contexts from this view: under owned runs,
    /// non-child members stop at 248 so the direct child's exec chain
    /// keeps 8 for its own re-arms. `None` for the child itself and
    /// outside owned runs (they draw to 256). The refusal names the
    /// reserve, distinct from total exhaustion: contexts remain, held
    /// for the child.
    pub(in crate::discovery::engine) fn loader_reserve_refusal(
        &self,
        view_id: ProcessViewId,
    ) -> Option<String> {
        use crate::discovery::loader::{
            LOADER_CHILD_RESERVE_REASON, MAX_LOADER_CONTEXTS, OWNED_CHILD_CONTEXT_RESERVE,
        };
        if self.owned_run.child_pid().is_none()
            || !matches!(self.inputs.scope(), Scope::Cgroup { .. })
        {
            return None;
        }
        if self.owned_run_view(view_id) {
            return None;
        }
        if self.loader_registry.allocated_contexts()
            >= MAX_LOADER_CONTEXTS - OWNED_CHILD_CONTEXT_RESERVE
        {
            return Some(LOADER_CHILD_RESERVE_REASON.into());
        }
        None
    }

    /// Whether the ownership gate in `arm_loader_or_partial` keeps this view
    /// unarmed: in a multi-process scope, a view that owns no provider module
    /// and no pin claim stays exploratory.
    pub(in crate::discovery::engine) fn loader_arming_gated(&self, view_id: ProcessViewId) -> bool {
        // The owned run child is the one named generation: it always
        // arms, even provider-free under the run-tree cgroup scope, so
        // the pause follows its exec chain as it did when runs were
        // exact-PID captures. Every other provider-free member view
        // stays exploratory.
        if self.owned_run_view(view_id) || self.getter.is_getter_view(view_id) {
            return false;
        }
        // Owned run-tree members all arm (E1): the run owns the whole
        // tree and short-lived descendants dlopen between frame passes,
        // so every member's loader hook must be live to catch first
        // use; the hook's record then drives the rescan that learns the
        // file. Contexts stay finite (256 lifetime IDs with their
        // honest exhaustion gap); user cgroup and system scopes keep
        // exploration.
        if self.owned_run.child_pid().is_some()
            && matches!(self.inputs.scope(), Scope::Cgroup { .. })
        {
            return false;
        }
        self.admits_generations() && !self.view_owns_provider(view_id)
    }
}
