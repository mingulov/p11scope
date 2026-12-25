//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

pub(super) const LOOK_SUBJECT: &str = "post-arm provider discovery";
pub(super) const LOOK_INCOMPLETE: &str = "the one-shot loader-arm catch-up scan did not complete";

impl Engine {
    /// A look that was stopped before it was applied. The scan ran, so its
    /// counters settle; the look stays owed, or ends with a row when it was
    /// cut too often.
    fn cut_look(
        &mut self,
        scan_counters: DiscoveryCounters,
        given_up: bool,
    ) -> DiscoveryRecordOutcome {
        for skip in self.absorb_scan_counters(scan_counters) {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        if !given_up {
            return DiscoveryRecordOutcome::LoaderScanCut { changed: false };
        }
        self.mark_partial(LOOK_SUBJECT, LOOK_INCOMPLETE);
        DiscoveryRecordOutcome::applied(false, false)
    }

    /// Loader transaction choke (fix2): every fallible step routes through
    /// [`classify_loader_step_error`]. Per-process failures return
    /// `Err(LoaderStepError::PerProcess)` for the caller to file as that
    /// path's counted gap; only observer-wide/internal failures return
    /// `Err(LoaderStepError::Fatal)`. There is deliberately no `?` in this
    /// body (pinned by `loader_transaction_has_no_bare_propagate`).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn process_validated_loader_scan(
        &mut self,
        position: usize,
        context_id: LoaderContextId,
        hook_ts_ns: Option<u64>,
        catchup_authority: Option<LoaderAuthority>,
        terminal_owner: Option<LoaderContextId>,
        terminal_exports: &[DynamicExportIdentity],
        mode: LoaderScanMode,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        classify: Option<LoaderHitClass>,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        #[cfg(test)]
        if mode == LoaderScanMode::Memory {
            self.loader.loader_memory_scan_attempts =
                self.loader.loader_memory_scan_attempts.saturating_add(1);
            if std::mem::take(&mut self.loader.fail_next_loader_memory_scan) {
                return Err(classify_loader_step_error(
                    LoaderStep::Scan,
                    LoaderHelper::ScanChannel,
                    "test-forced loader memory scan failure".to_string(),
                ));
            }
        }
        #[cfg(test)]
        if let Some(pid) = self.loader.kill_pid_before_loader_scan_for_test.take() {
            Self::reap_pid_for_test_hook(pid);
        }
        let broad_admit = self.selection.broad_admit();
        let record_path = catchup_authority.is_none();
        let cancel = self.inputs.cancel_flag().map(Arc::as_ref);
        // The scan takes this mark on entry (see the initial scan above).
        let held_pid = self.view_table.views()[position].pid();
        self.budget
            .set_scan_view_held(self.member_stops.is_held(held_pid));
        let (scan_result, scan_counters) = match mode {
            LoaderScanMode::Memory => Self::scan_retained_view(
                &self.view_table.views()[position],
                self.inputs.module_hints(),
                self.inputs.hooks(),
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                None,
                Filing::Acquire(self.handles.filer(), DeferredReason::Live),
            ),
            LoaderScanMode::MetadataOnly => Self::scan_retained_view_without_memory(
                &self.view_table.views()[position],
                self.inputs.module_hints(),
                self.inputs.hooks(),
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                Filing::Acquire(self.handles.filer(), DeferredReason::Live),
            ),
        };
        #[cfg(test)]
        let (scan_result, scan_counters) =
            self.inject_scan_fault_for_test(scan_result, scan_counters);
        // 6.14 Option B: learn the scanned generation's executable path.
        elf_needed::learn_view_exe(&mut self.extensive, &self.view_table.views()[position]);
        self.turnover.note_deep_scan();
        // Cut short by the pass allowance: what it found counts, and the next
        // tick scans the whole view again.
        // Cut too often: no later pass takes this scan up again.
        let given_up = self.budget.waits_for_next_pass() && !self.owe_cut_scan(position);
        #[cfg(test)]
        if catchup_authority.is_some()
            && let Some(after_scan) = self.loader.loader_arm_scan_after_scan.take()
        {
            after_scan(self);
        }
        #[cfg(test)]
        if catchup_authority.is_none()
            && let Some(after_scan) = self.loader.loader_record_scan_after_scan.take()
        {
            after_scan(self);
        }
        #[cfg(test)]
        let record_path_scan = catchup_authority.is_none();
        if let Some(expected) = catchup_authority {
            // Domain before consequence: a scan error that classifies
            // observer-fatal seals its counters and propagates even when
            // the target provably exited (observer failure is independent
            // of the exit). Only a typed per-process error may take the
            // proven-exit silent path below. The peek is pure
            // classification; `settle_scan_error` re-classifies on the
            // fatal path.
            if let Err(error) = &scan_result
                && matches!(
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::ScanChannel,
                        format!("{error:#}"),
                    ),
                    LoaderStepError::Fatal(_)
                )
            {
                return Err(self.settle_scan_error(error, scan_counters));
            }
            // Proven exit before scan settlement stays the silent ordinary
            // end (no counters kept: retirement owns exit accounting, and
            // filing discoveries for a gone process would misattribute).
            if self.exit_proven(self.view_table.views()[position].id()) {
                return Ok(DiscoveryRecordOutcome::applied(false, true));
            }
            // A hard scan error classifies before settlement (Devin fix2
            // #1): per-process failures gap via the service exactly as
            // before, observer/internal failures propagate typed. Counters
            // absorb FIRST: partial evidence already collected is kept and
            // recorded; the gap covers only the rest.
            if let Err(error) = &scan_result {
                return Err(self.settle_scan_error(error, scan_counters));
            }
            // A spent frame does not count: it takes on no new look, but a
            // finished scan is applied, or a look that needs more than one
            // frame would never end.
            if self.budget.stopped_now().is_some()
                || self.cancellation_requested()
                || session.mutation_stopped()
            {
                return Ok(self.cut_look(scan_counters, given_up));
            }
            let key = PendingLoaderScanKey {
                view: self.view_table.views()[position].id(),
                context: context_id,
            };
            // The re-proof settles before the exit/budget checks: a fatal
            // proof propagates even when the target exited or the frame is
            // spent (observer failure is independent of both), and a failed
            // proof is never dropped by an earlier return.
            match self.loader_arm_scan_authority(position, key) {
                // Same arm shapes as the service pre-check (pinned):
                // rewrapping moves the classified values, no new gap.
                AuthorityOutcome::Failed(LoaderStepError::Fatal(fatal)) => {
                    // The scan ran, so its counters seal at the site (kept
                    // evidence) before the fatal propagates bare: no later
                    // scan, quiesce pass, or terminal drain can overwrite or
                    // strand them.
                    let skipped = self.absorb_scan_counters(scan_counters);
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(LoaderStepError::Fatal(fatal));
                }
                // The allowance ended inside the proof: no failure of it.
                AuthorityOutcome::Failed(LoaderStepError::PerProcess(_))
                    if self.budget.waits_for_next_pass() =>
                {
                    let given_up = !self.owe_cut_scan(position);
                    return Ok(self.cut_look(scan_counters, given_up));
                }
                AuthorityOutcome::Failed(LoaderStepError::PerProcess(gap)) => {
                    // Post-scan re-proof failed for one process: the scan
                    // ran, so its counters settle first (kept evidence);
                    // the unconfirmed scan propagates typed to the service
                    // gap, never silent loss.
                    let skipped = self.absorb_scan_counters(scan_counters);
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(LoaderStepError::PerProcess(gap));
                }
                AuthorityOutcome::Mismatch(proof) => {
                    // Superseded work is discarded by design (the
                    // superseding pass redoes it); the proof rides on
                    // diagnostics for triage.
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: loader catch-up post-scan authority mismatch ({proof:?}); scan discarded"
                        );
                    }
                    return Ok(DiscoveryRecordOutcome::applied(false, true));
                }
                AuthorityOutcome::Proven(current) => {
                    if self.exit_proven(self.view_table.views()[position].id()) {
                        // Proven exit after a proven re-proof stays the
                        // silent ordinary end (no counters kept: retirement
                        // owns exit accounting).
                        return Ok(DiscoveryRecordOutcome::applied(false, true));
                    }
                    // Proven stale settles before deferral (like the
                    // mismatch arm above): a superseded binding proven by
                    // the re-proof must never file a deferral gap or seal
                    // its counters just because the frame crossed its
                    // deadline during the re-proof itself.
                    if current != expected {
                        // Stale proof (re-proof moved past the expected
                        // authority): superseded, silent as a mismatch. The
                        // scan observed the superseded generation, so its
                        // counters drop with it (filing would misattribute
                        // to the new binding).
                        if crate::run::capture_diagnostics_on() {
                            eprintln!(
                                "p11scope: loader catch-up post-scan authority mismatch ({:?}); scan discarded",
                                AuthorityMismatch::StaleAuthority
                            );
                        }
                        return Ok(DiscoveryRecordOutcome::applied(false, true));
                    }
                    if self.budget.stopped_now().is_some() {
                        // The re-proof took the rest of the allowance.
                        let given_up =
                            self.budget.waits_for_next_pass() && !self.owe_cut_scan(position);
                        return Ok(self.cut_look(scan_counters, given_up));
                    }
                }
            }
        }
        let (mut found, mut fresh_pins, found_complete) = match scan_result {
            Ok(value) => value,
            Err(error) => {
                return Err(self.settle_scan_error(&error, scan_counters));
            }
        };
        let mut skipped = self.absorb_scan_counters(scan_counters);
        if !record_path && !found_complete {
            self.mark_partial(LOOK_SUBJECT, LOOK_INCOMPLETE);
        }
        // Test-only: a one-shot incomplete verdict on the record path
        // (a catch-up scan has its own verdict), so the
        // dispatch twin pins the live `found_complete` plumbing.
        #[cfg(test)]
        let found_complete = if record_path_scan
            && std::mem::take(&mut self.loader.loader_force_record_scan_incomplete)
        {
            false
        } else {
            found_complete
        };
        self.note_scan_observed(
            self.view_table.views()[position].id(),
            self.view_table.views()[position].view_admission(),
            &found,
        );
        // A loader hit can map a manifest getter's object: owe the view a
        // getter pass on the next tick (the catch-up scan after an arm is
        // followed by that tick's own export pass). No rescan is requested:
        // it would retire this loader context with its deferred scans.
        if record_path && self.getter_manifest_active() {
            self.getter.owe_pass(self.view_table.views()[position].id());
        }
        if mode == LoaderScanMode::MetadataOnly {
            Self::restore_retained_decode_state(&mut found, self.publish.modules());
        } else if found_complete {
            let view = self.view_table.views()[position].id();
            let returned = super::returned_tables::returned_tables_not_scanned(
                self.publish.modules().iter().map(|module| &module.scanned),
                &found,
                &skipped,
                view,
            );
            if !returned.is_empty() {
                // The scan pinned what it found; these files are opened and
                // identified again, so a changed one is not carried on.
                match pin_scanned_view_objects_with_table(
                    &self.view_table.views()[position],
                    &returned,
                    &mut self.budget,
                    None,
                    self.handles.filer(),
                    DeferredReason::Live,
                ) {
                    Ok((pins, pin_skips)) => {
                        skipped.extend(pin_skips);
                        skipped.extend(fresh_pins.absorb(pins));
                        for module in returned {
                            self.merge_tables_marked(&mut found, module);
                        }
                    }
                    Err(error) => self.mark_partial("live export discovery", &error),
                }
            }
        }
        // Benign-hit accounting (W4-1): a record-driven scan classifies
        // exactly its own hit, before this view's retained modules are
        // replaced below. Pin and plan skips land later and gap
        // independently; the scan's own completeness verdict already
        // fails closed on truncating skips.
        if let Some(class) = classify {
            let view_id = self.view_table.views()[position].id();
            let retained_before: Vec<ScannedModule> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            self.classify_loader_record_scan(
                view_id,
                class,
                &retained_before,
                &found,
                found_complete,
            );
        }
        // A catch-up has no loader occurrence to seed an already published
        // provider again. Keep the full candidate scan, but request export
        // work only for provider facts this scan actually added or changed.
        let export_modules: Vec<_> = found
            .iter()
            .filter(|module| {
                hook_ts_ns.is_some()
                    || !self
                        .publish
                        .modules()
                        .iter()
                        .any(|current| current.scanned == **module)
            })
            .cloned()
            .collect();
        let late_modules: Vec<_> = if hook_ts_ns.is_none() {
            let retained: Vec<_> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view == self.view_table.views()[position].id())
                .map(|module| module.scanned.clone())
                .collect();
            export_modules
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let Some(loader) = self
            .loader_registry
            .context(context_id)
            .map(|context| context.spec.loader)
        else {
            // Single-threaded re-lookup after validation: disappearance is an
            // internal invariant breach (no retirement interleaves here).
            // The absorbed rows still file first (kept evidence); then the
            // direct fatal (no helper failed): allowlisted internal-breach
            // construction site, named for triage.
            for skip in skipped {
                self.mark_partial(&skip.subject, &skip.reason);
            }
            return Err(LoaderStepError::Fatal(ObserverFatal::internal(
                FatalSite::ProcessValidatedLoaderScan,
                "loader context disappeared after record validation".to_string(),
            )));
        };
        let view_id = self.view_table.views()[position].id();
        // An incomplete scan is not proof that a provider disappeared: when
        // the memory rescan was bounded, this view's existing modules are
        // retained after their pins revalidate instead of being replaced by
        // partial results. A contradicted observation is not partial
        // evidence, though: fresh pins that disprove a retained identity
        // never credit fresh facts to the disproved identity — the
        // incomplete path refuses those facts, other paths replace —
        // and a metadata scan refuses retention for a contradicted
        // module even though unpinned restored dependencies are
        // preserved.
        // Metadata-only scans keep their own explicit
        // table restoration above; failed revalidation falls through to the
        // replacement below, so stale identity still retires. A rescan that
        // finds exactly the same files also retains their pin IDs — but
        // only when the fresh pins reprove every retained physical
        // identity they name, including dependencies: equal maps keys
        // alone never suffice (an in-place rewrite, a same-key
        // collision, or a moved path must replace, not credit new
        // bytes as the old file). On a complete scan the retained IDs
        // keep their slots while the fresh module facts replace the
        // view's modules below; only an incomplete scan unions its
        // partial facts into the retained ones.
        let mut retained_files: Vec<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view == view_id)
            .map(|module| {
                (
                    module.scanned.mount_namespace,
                    module.scanned.key,
                    module.scanned.path.clone(),
                    module.scanned.pre_copy_up,
                )
            })
            .collect();
        retained_files.sort();
        let mut found_files: Vec<_> = found
            .iter()
            .map(|module| {
                (
                    module.mount_namespace,
                    module.key,
                    module.path.clone(),
                    module.pre_copy_up,
                )
            })
            .collect();
        found_files.sort();
        let same_files =
            retained_files == found_files && self.view_table.views()[position].still_the_same();
        // A metadata-only scan never observes memory: its restored tables
        // are retained hearsay, and their dependencies carry no fresh
        // pins. Whole-view reproof would therefore refuse every unchanged
        // announcement and retire validated coverage through replacement.
        // The metadata arm instead refuses only a positively contradicted
        // module; unpinned restored dependencies are preserved until the
        // deferred memory scan proves them fresh.
        let revalidated = (!found_complete
            && mode == LoaderScanMode::Memory
            && self.view_table.views()[position].still_the_same()
            && self.view_pins_unchanged(view_id))
            || (same_files
                && self.view_pins_unchanged(view_id)
                && if mode == LoaderScanMode::MetadataOnly {
                    found.iter().all(|module| {
                        !self
                            .publish
                            .pinned()
                            .fresh_pins_contradict_module(&fresh_pins, module)
                    })
                } else {
                    self.publish
                        .pinned()
                        .fresh_pins_reprove(&fresh_pins, &found)
                });
        let (candidate_pins, raw_modules) = if revalidated {
            // An incomplete scan retains what it did not observe, but a
            // fresh observation that positively disproves its retained
            // identity must not union its facts into the disproved
            // module: the retained facts stay while the contradicted
            // fresh ones are refused. Missing evidence (no fresh pin)
            // is never a disproof and keeps the conservative union.
            // Complete scans need no filter: retention there already
            // required whole-view reproof.
            let found: Vec<ScannedModule> = if found_complete {
                found
            } else {
                found
                    .into_iter()
                    .filter(|module| {
                        !self
                            .publish
                            .pinned()
                            .fresh_pins_contradict_module(&fresh_pins, module)
                    })
                    .collect()
            };
            let mut candidate_pins = self.publish.pinned().clone();
            // Fresh pins cover only newly observed modules: re-pinning
            // retained ones under an exhausted budget would reject their
            // keys and drop exactly what revalidation just approved.
            // `fresh_pins` (all of `found`, pinned during the scan) is
            // discarded here; its skips are already in `skipped` as
            // evidence, and its cache priming makes this second pin cheap.
            let retained: Vec<ScannedModule> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            let new_modules: Vec<ScannedModule> = found
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect();
            #[cfg(test)]
            if let Some(pid) = self
                .loader
                .kill_pid_between_revalidate_and_repin_for_test
                .take()
            {
                Self::reap_pid_for_test_hook(pid);
            }
            let pin_start = crate::attach::monotonic_ns();
            let pinned = pin_scanned_view_objects_with_table(
                &self.view_table.views()[position],
                &new_modules,
                &mut self.budget,
                None,
                self.handles.filer(),
                DeferredReason::Live,
            );
            self.stage_timings.span(
                crate::timing::StageKind::Pin,
                "pin_new_modules",
                pin_start,
                crate::attach::monotonic_ns(),
            );
            let (new_pins, pin_skips) = match pinned {
                Ok(value) => value,
                Err(error) => {
                    // The absorbed rows still file first (kept evidence):
                    // the re-pin failure ends the transaction, so no later
                    // step files them.
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        error,
                    ));
                }
            };
            skipped.extend(pin_skips);
            skipped.extend(candidate_pins.absorb(new_pins));
            let mut raw_modules: Vec<_> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            if found_complete {
                // A complete scan proved its facts: rebuild the view's
                // modules from the fresh snapshot while the retained pin
                // IDs above keep their slots. Tables, exports, load
                // counts and finished flags the scan disproved retire
                // instead of lingering in the union.
                for module in found {
                    self.merge_tables_marked(&mut raw_modules, module);
                }
            } else {
                let mut retained = retained;
                for module in found {
                    self.merge_tables_marked(&mut retained, module);
                }
                raw_modules.extend(retained);
            }
            // The fast path must not skip ownership cleanup: pins no
            // surviving module references (retired by an earlier metadata
            // step, or otherwise unowned) are reclaimed here rather than
            // cloned again, or a later mutation of an unloaded file
            // poisons capture-wide revalidation.
            let surviving: Vec<ScannedModule> = raw_modules
                .iter()
                .filter(|module| module.view == view_id)
                .cloned()
                .collect();
            let resolve = self.loader_resolve_set(loader);
            candidate_pins.prune_view_pins_to_modules_proven(
                view_id,
                &surviving,
                &resolve,
                RetirementProof::IdentityChanged,
            );
            (candidate_pins, raw_modules)
        } else if mode == LoaderScanMode::MetadataOnly
            && self.view_table.views()[position].still_the_same()
        {
            // A metadata scan pinned its modules before their tables
            // were restored, so its fresh pins lack the restored
            // tables' dependency pins. Replacing the whole view's
            // ownership with that set would drop exactly those pins
            // and retire every provider in the view whenever the
            // module set grows or one identity changes. Reconcile per
            // module instead: keep each module whose fresh pins do
            // not contradict it and whose retained objects still
            // match their pins, pin newly observed modules fresh, and
            // retire only the contradicted or changed ones. A
            // retained module a complete scan no longer observes
            // retires with its facts, and its pins are pruned with
            // them below: leaving them held would let the deferred
            // memory scan's fast path clone the same obsolete
            // ownership again.
            let retained: Vec<ScannedModule> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view == view_id)
                .map(|module| module.scanned.clone())
                .collect();
            let (kept_found, dropped_found): (Vec<ScannedModule>, Vec<ScannedModule>) =
                found.into_iter().partition(|module| {
                    !self
                        .publish
                        .pinned()
                        .fresh_pins_contradict_module(&fresh_pins, module)
                        && scanned_module_objects_unchanged(self.publish.pinned(), module)
                });
            let mut candidate_pins = self.publish.pinned().clone();
            let new_modules: Vec<ScannedModule> = kept_found
                .iter()
                .filter(|module| is_newly_observed_module(&retained, module))
                .cloned()
                .collect();
            #[cfg(test)]
            if let Some(pid) = self
                .loader
                .kill_pid_between_revalidate_and_repin_for_test
                .take()
            {
                Self::reap_pid_for_test_hook(pid);
            }
            let pin_start = crate::attach::monotonic_ns();
            let pinned = pin_scanned_view_objects_with_table(
                &self.view_table.views()[position],
                &new_modules,
                &mut self.budget,
                None,
                self.handles.filer(),
                DeferredReason::Live,
            );
            self.stage_timings.span(
                crate::timing::StageKind::Pin,
                "pin_new_modules",
                pin_start,
                crate::attach::monotonic_ns(),
            );
            let (new_pins, pin_skips) = match pinned {
                Ok(value) => value,
                Err(error) => {
                    // The absorbed rows still file first (kept evidence):
                    // the re-pin failure ends the transaction, so no later
                    // step files them.
                    for skip in skipped {
                        self.mark_partial(&skip.subject, &skip.reason);
                    }
                    return Err(classify_loader_step_error(
                        LoaderStep::Pin,
                        LoaderHelper::PinRevalidate,
                        error,
                    ));
                }
            };
            skipped.extend(pin_skips);
            skipped.extend(candidate_pins.absorb(new_pins));
            let mut raw_modules: Vec<_> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            if found_complete {
                for module in kept_found {
                    self.merge_tables_marked(&mut raw_modules, module);
                }
            } else {
                let mut kept_retained: Vec<_> = retained
                    .into_iter()
                    .filter(|module| {
                        is_newly_observed_module(&dropped_found, module)
                            && scanned_module_objects_unchanged(self.publish.pinned(), module)
                    })
                    .collect();
                for module in kept_found {
                    self.merge_tables_marked(&mut kept_retained, module);
                }
                raw_modules.extend(kept_retained);
            }
            // Reconcile pin ownership with the retired facts atomically:
            // kept modules keep their exact retained identities, while
            // contradicted, changed or unobserved modules lose their pins
            // here instead of lingering until a replacing scan.
            let surviving: Vec<ScannedModule> = raw_modules
                .iter()
                .filter(|module| module.view == view_id)
                .cloned()
                .collect();
            let resolve = self.loader_resolve_set(loader);
            candidate_pins.prune_view_pins_to_modules_proven(
                view_id,
                &surviving,
                &resolve,
                RetirementProof::IdentityChanged,
            );
            (candidate_pins, raw_modules)
        } else {
            let mut candidate_pins = self.publish.pinned().clone();
            let resolve = self.loader_resolve_set(loader);
            skipped.extend(candidate_pins.replace_view_pins_with_claims_for(
                view_id,
                fresh_pins,
                &resolve,
                &[loader],
            ));
            let mut raw_modules: Vec<_> = self
                .publish
                .modules()
                .iter()
                .filter(|module| module.scanned.view != view_id)
                .map(|module| module.scanned.clone())
                .collect();
            for module in found {
                self.merge_tables_marked(&mut raw_modules, module);
            }
            (candidate_pins, raw_modules)
        };
        // A budget wait anywhere in the fresh or revalidation pins
        // leaves the pin set incomplete: drop the candidate uncommitted
        // and let the caller re-park only its own context — never a
        // partial commit, never a double apply.
        if pins_waited_for_handles_budget(&skipped) {
            return Ok(DiscoveryRecordOutcome::LoaderScanDeferred);
        }
        // The scanned view is this rebuild's fresh view; committed
        // carried views ride through it. The choke authorizes the former
        // and denies the latter (spec §3). No normalize runs here: the
        // rebuild snapshots its riding carriers itself.
        let fresh = BTreeSet::from([view_id]);
        let others_ended = self.others_ended(view_id);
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
        let observed = candidate_timing_keys(&candidate, &export_modules);
        if let Some(hook_ts_ns) = hook_ts_ns {
            self.observe_causal_timing(&observed, hook_ts_ns);
        }
        let late_observed = candidate_timing_keys(&candidate, &late_modules);
        let collected = self.collect_dynamic_export_work(
            context_id,
            &export_modules,
            &candidate.pinned,
            session,
            terminal_owner.is_some(),
            terminal_exports,
        );
        let required_seed_complete = self.place_count_only_seeds(
            &mut candidate,
            &collected.count_only_seeds,
            collected.required_seed_complete,
        );
        // Closed before this apply (the pause cleanup's batch, or an
        // earlier record of this batch closed them). An apply that closes
        // additions itself names its own cause and leaves its own retry.
        let closed_on_entry = !*additions_allowed;
        let subject = self.view_table.views()[position].id();
        let brought = candidate.brings_hooks();
        let outcome = match self.apply_candidate_for(session, candidate, additions_allowed, subject)
        {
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
        let changed = outcome.changed;
        let mut required_complete = required_seed_complete && outcome.required_complete();
        if outcome.accepted() && !late_observed.is_empty() {
            for module in late_observed {
                self.timings.lose(&module);
            }
            self.mark_live_loss(
                "post-arm provider discovery",
                "a provider was first observed after loader rearm; calls across the unarmed window and before attachment are unknown",
            );
            required_complete = false;
        }
        if terminal_owner.is_none() && outcome.accepted() {
            let view = self.view_table.views()[position].id();
            // A record pass has no end of its own that could request the
            // skipped work safely, so the batch tail does. An apply that
            // closed additions itself names its own cause and owes nothing.
            if closed_on_entry && !outcome.static_failure_targets.is_empty() {
                let seeds = collected
                    .count_only_seeds
                    .iter()
                    .map(|seed| {
                        StoredSeed::of(self.publish.pinned(), seed.object, seed.file_offset)
                    })
                    .collect();
                self.attach_debt.owe_blocked_static(
                    view,
                    outcome.static_failure_targets.clone(),
                    seeds,
                );
            }
            let (retire, dynamic_complete, _, _) = self.attach_export_work(
                view,
                &collected.dynamic,
                ExportPass::LoaderRecord { closed_on_entry },
                session,
                additions_allowed,
            );
            if !dynamic_complete {
                required_complete = false;
            }

            if retire {
                let view = self.view_table.views()[position].id();
                self.queue_stale_views(&[view].into_iter().collect(), pending_views);
            }
            for work in &collected.dynamic {
                if let Some(binding) = work.selection_binding
                    && self
                        .selection
                        .bindings()
                        .get(&binding.id)
                        .is_some_and(|binding| binding.attached)
                {
                    self.open_owned_selection(binding.id);
                }
            }
        } else {
            lose_unperformed_dynamic_work(&mut self.timings, &collected.dynamic);
        }
        if record_path {
            self.name_put_off_report(&outcome, brought, subject);
        } else if !outcome.accepted() {
            // Nothing was applied. A pending hook retirement ends; any other
            // refusal is tried again as often as a cut scan.
            let pid = self.view_table.views()[position].pid();
            if outcome.disposition == ApplyDisposition::Deferred || self.tick.retry_cut_scan(pid) {
                return Ok(DiscoveryRecordOutcome::LoaderScanCut { changed });
            }
            self.mark_partial(LOOK_SUBJECT, LOOK_INCOMPLETE);
        }
        Ok(DiscoveryRecordOutcome::applied(changed, required_complete))
    }
}
