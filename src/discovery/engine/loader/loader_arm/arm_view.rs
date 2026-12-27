//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    /// Whether this process stood still from its last scan until now: a stopped
    /// member, or the run's child in a pause cycle that holds it.
    fn stopped_through_arm(&self, view: ProcessViewId, pid: u32) -> bool {
        self.member_stops.is_held(pid)
            || (self.owned_run.is_paused_batch()
                && self.owned_run_view(view)
                && !self.loader.ran_unpaused(view))
    }

    pub(in crate::discovery::engine) fn arm_loader_for_view(
        &mut self,
        position: usize,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> std::result::Result<bool, LoaderArmFailure> {
        let view_id = self.view_table.views()[position].id();
        if !self.loader_registry.ids_for_view(view_id).is_empty() {
            return Ok(false);
        }
        let pid = self.view_table.views()[position].pid();
        if Self::loader_exe_is_gone(pid)
            && !(self.view_table.views()[position]
                .retained_pin()
                .main_thread_gone()
                && self.view_table.views()[position].still_the_same())
        {
            return Err(LoaderArmFailure::NotArmable);
        }
        #[cfg(test)]
        if std::mem::take(&mut self.loader.fail_next_loader_locate_for_test) {
            let reason = self
                .loader
                .fail_next_loader_locate_reason_for_test
                .take()
                .unwrap_or("No such file or directory (os error 2)");
            return Err(LoaderArmFailure::ordinary(anyhow!("{reason}")));
        }
        let Some(locator) =
            Self::loader_locator(&self.view_table.views()[position], &mut self.budget)?
        else {
            return Err(LoaderArmFailure::NotArmable);
        };
        let loader_path = locator.authority.loader_path.clone();
        let loader_module = mapped_object(
            &self.view_table.views()[position],
            &locator.authority.loader_maps[0],
            &loader_path,
        );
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
            "pin_loader_module",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        #[cfg_attr(not(test), expect(unused_mut, reason = "only a test injects a skip"))]
        let (loader_pins, mut loader_skips) = pinned.map_err(anyhow::Error::msg)?;
        #[cfg(test)]
        if let Some(skip) = self.loader.inject_loader_pin_skip_for_test.take() {
            loader_skips.push(skip);
        }
        // A budget wait defers arming for a refresh with its counted
        // gap: the view re-arms next tick instead of binding partial.
        if pins_waited_for_handles_budget(&loader_skips) {
            self.file_handles_wait_gap();
            return Err(LoaderArmFailure::Deferred {
                changed: false,
                site: ArmDeferralSite::PinsWait,
            });
        }
        // The loader pin of a group in its final exit fails on its gone
        // namespace or mappings: the group is ending, not refused. Only
        // when every skip is such a per-process refusal; a budget stop or
        // any other skip keeps the arming gap.
        if !loader_skips.is_empty()
            && loader_skips.iter().all(skip_is_ending_refusal)
            && self.original_ending(view_id)
        {
            self.invalidate_causal_timing();
            return Err(LoaderArmFailure::NotArmable);
        }
        let skipped = loader_skips;
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let Some(local_loader_id) =
            loader_pins.id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        else {
            return self.loader_arm_gap(view_id, "the exact loader mapping could not be pinned");
        };
        let (loader_facts, fresh_loader_facts) = loader_elf_facts(
            &loader_pins
                .file_for(local_loader_id)
                .expect("the just-pinned loader has its retained file"),
            &mut self.budget,
        )
        .map_err(anyhow::Error::msg)?;
        let pinned_loader_file = FileSnapshot::read(
            &loader_pins
                .file_for(local_loader_id)
                .expect("the just-pinned loader has its retained file"),
        )
        .map_err(anyhow::Error::msg)?;
        if pinned_loader_file != locator.authority.interpreter_file
            || loader_facts.abi != locator.authority.executable_abi
        {
            return self.loader_arm_gap(
                view_id,
                "the mapped loader did not match the retained PT_INTERP target",
            );
        }
        let Some(hook) = loader_facts.hook.clone().map_err(anyhow::Error::msg)? else {
            return self.loader_arm_gap(
                view_id,
                "the exact loader had no executable _dl_debug_state definition",
            );
        };
        let loader_mapping =
            match unique_mapping_for_offset(&locator.authority.loader_maps, hook.file_offset) {
                Ok(mapping) => mapping,
                Err(reason) => return self.loader_arm_gap(view_id, &reason),
            };
        let state_address = loader_facts
            .state_address
            .clone()
            .map_err(anyhow::Error::msg)?;

        let (candidate, loader) = self
            .loader_candidate(
                view_id,
                &loader_module,
                &loader_pins,
                local_loader_id,
                skipped,
            )
            .map_err(LoaderArmFailure::invariant)?;
        let Some(loader) = loader else {
            self.mark_partial(
                "live loader arming",
                "the loader lost canonical identity during reconciliation",
            );
            // Test-only: this loss returns `Ok` below, so the
            // per-attempt outcome trace alone would call it benign.
            // Record the failure kind here (see `loader_arm_gap`).
            #[cfg(test)]
            self.record_arm_outcome(view_id, Some(pid), ArmOutcomeKind::OrdinaryFailure);
            let outcome = self
                .apply_candidate_for(session, candidate, additions_allowed, view_id)
                .map_err(LoaderArmFailure::invariant)?;
            self.queue_apply_outcome(&outcome, pending_views);
            return Ok(outcome.changed);
        };
        // Owned-child reserve: non-child members refuse once the
        // registry reaches the reserve line, so the direct child's own
        // re-arms never lose the last contexts to descendant churn. The
        // refusal names the reserve (its own finite reason).
        if let Some(refusal) = self.loader_reserve_refusal(view_id) {
            self.loader_registry.record_preflight_failure();
            return Err(LoaderArmFailure::ordinary(anyhow!(refusal)));
        }
        let prepared = match self.loader_registry.preflight(LoaderContextSpec {
            view: view_id,
            loader,
            mapping: Some(loader_mapping.clone()),
            hook,
            state_address,
        }) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.loader_registry.record_preflight_failure();
                return Err(LoaderArmFailure::ordinary(anyhow!(error)));
            }
        };
        let cookie = prepared.cookie();
        let outcome = self
            .apply_candidate_for(session, candidate, additions_allowed, view_id)
            .map_err(LoaderArmFailure::invariant)?;
        self.queue_apply_outcome(&outcome, pending_views);
        let changed = outcome.changed;
        if !outcome.accepted() || !*additions_allowed {
            // A silent sibling-driven abort — or an already-closed tick —
            // denied this arm before any binding was attempted: the
            // refused apply committed nothing and disclosed nothing, so
            // a still-valid view retries next tick instead of filing an
            // unbound gap for loads that were never refused. The same when
            // hooks were being retired. Loud denials keep today's record
            // under their disclosed cause.
            let silent_deny = outcome.silent_proven_exit_abort
                || outcome.disposition == ApplyDisposition::Deferred
                || (outcome.accepted() && !outcome.detach_failed);
            let still_valid = self
                .view_table
                .views()
                .get(position)
                .is_some_and(|view| view.id() == view_id && view.still_the_same());
            if silent_deny && still_valid {
                return Err(LoaderArmFailure::Deferred {
                    changed,
                    site: ArmDeferralSite::ApplyDenied,
                });
            }
            return Ok(changed);
        }
        let context = self
            .loader_registry
            .prepare(prepared)
            .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
        let mut revalidation_error = None;
        #[cfg(test)]
        if !self.member_stops.is_held(pid) && !self.owned_run.is_paused_batch() {
            crate::discovery::pause::outlast_load_for_test();
        }
        let attach_dynamic_loader_start = crate::attach::monotonic_ns();
        let attach = generation_checked_mutation(
            || {
                if !self.view_table.views()[position].still_the_same() {
                    return false;
                }
                // Loader-scoped: the locator re-proof below re-proves the
                // executable/interpreter identity; only this loader's pin
                // gates its own attach.
                match self.publish.pinned().check_object_unchanged(loader) {
                    Ok(true) => {}
                    Ok(false) => return false,
                    Err(error) => {
                        revalidation_error = Some(
                            anyhow!(error).context("retained object revalidation unavailable"),
                        );
                        return false;
                    }
                }
                match Self::loader_locator(&self.view_table.views()[position], &mut self.budget) {
                    Ok(Some(current)) => {
                        current.authority == locator.authority
                            && current.maps.contains(&loader_mapping)
                    }
                    Ok(None) => false,
                    Err(error) => {
                        revalidation_error = Some(error.context("loader revalidation unavailable"));
                        false
                    }
                }
            },
            || {
                session.attach_dynamic_loader(
                    context,
                    pid,
                    loader,
                    hook.file_offset,
                    cookie,
                    self.publish.pinned(),
                )
            },
        );
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "attach_dynamic_loader",
            attach_dynamic_loader_start,
            crate::attach::monotonic_ns(),
        );
        let generation_lost = match attach {
            GenerationMutation::Committed(Ok(_)) => {
                self.loader_registry
                    .mark_attached(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                // This arm read the loader and both revalidation brackets
                // held: later arms of the unchanged file reuse its facts.
                if let Some(key) = fresh_loader_facts {
                    self.budget.note_loader_elf_facts(key, loader_facts);
                }
                // The process may have loaded a library between its last scan
                // and this attach. Neither of them saw that, and nothing scans
                // a process with a hook again without a load, so one look
                // follows. A stopped process loaded nothing.
                if !self.stopped_through_arm(view_id, pid) && !self.graph.finishing() {
                    let key = PendingLoaderScanKey {
                        view: view_id,
                        context,
                    };
                    if self.loader.pending_loader_arm_scans.len()
                        < crate::discovery::loader::MAX_LOADER_CONTEXTS
                    {
                        self.loader.pending_loader_arm_scans.insert(key);
                    } else {
                        self.mark_partial(
                            "post-arm provider discovery",
                            "the bounded loader-arm catch-up ledger was full",
                        );
                    }
                }
                false
            }
            GenerationMutation::PostcheckFailed(Ok(_)) => {
                self.loader_registry
                    .mark_attached(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                true
            }
            GenerationMutation::Committed(Err(error)) => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                match error {
                    DynamicLoaderAttachFailure::KernelUnavailable(_) => {
                        self.mark_partial(
                            "live loader arming",
                            "the fixed-purpose loader attachment failed",
                        );
                        false
                    }
                    error => {
                        return Err(LoaderArmFailure::invariant(anyhow!(
                            "dynamic loader attachment invariant failed: {error}"
                        )));
                    }
                }
            }
            GenerationMutation::PrecheckFailed => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                true
            }
            GenerationMutation::PostcheckFailed(Err(error)) => {
                self.loader_registry
                    .cancel_prepared(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                self.loader_registry
                    .remove(context)
                    .map_err(|error| LoaderArmFailure::invariant(anyhow!(error)))?;
                if matches!(&error, DynamicLoaderAttachFailure::KernelUnavailable(_)) {
                    true
                } else {
                    return Err(LoaderArmFailure::invariant(anyhow!(
                        "dynamic loader attachment invariant failed around generation change: {error}"
                    )));
                }
            }
        };
        if generation_lost {
            if let Some(error) = revalidation_error {
                self.queue_retirement(view_id, RetirementCause::ExecRefresh, pending_views);
                return Err(LoaderArmFailure::ordinary(error));
            }
            self.queue_stale_views(&[view_id].into_iter().collect(), pending_views);
            self.mark_generation_change(
                view_id,
                "live loader arming",
                "loader generation, mapping, or pinned identity changed during attach",
            );
            // A named target that provably exited mid-arm is the target
            // ending: its retirement is queued as an expected removal and the
            // capture ends the ordinary way. Only a replaced or unprovable
            // generation fails the named capture.
            if matches!(self.inputs.scope(), Scope::Pid(_)) && !self.original_exited(view_id) {
                return Err(LoaderArmFailure::ordinary(anyhow!(
                    "the named process generation changed during loader attachment"
                )));
            }
        }
        Ok(changed)
    }
}
