//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;

impl Engine {
    #[track_caller]
    pub(in crate::discovery::engine) fn reject_loader_record(&mut self, reason: &str) -> bool {
        self.loader_registry.reject_hit();
        self.mark_live_loss("live loader discovery", reason);
        false
    }

    /// An exit-caused loader reject (R-1): the registry's
    /// `context_failures` grows (one summand of the truncation total)
    /// and the exit-only count grows in the same step, so exit-only
    /// stays a subset of the total. The live loss is kept: a reject
    /// costs its causal timing proof even when an exit explains it.
    #[track_caller]
    pub(in crate::discovery::engine) fn reject_loader_record_exit_ended(
        &mut self,
        reason: &str,
    ) -> bool {
        self.loader_registry.reject_hit();
        self.loader.exit_ended_truncations = self.loader.exit_ended_truncations.saturating_add(1);
        self.loader.exit_ended_by_route[1] = self.loader.exit_ended_by_route[1].saturating_add(1);
        self.mark_live_loss("live loader discovery", reason);
        false
    }

    pub(in crate::discovery::engine) fn process_loader_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        deferred_mismatches: &mut Vec<ProcessViewId>,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        let QueuedDiscoveryRecord {
            record,
            terminal_owner,
            terminal_exports,
        } = queued;
        let record = &record;
        // A loader record that may map is a witness that the process may
        // have mapped another provider file (the exit-rescan account).
        if loader_record_may_map(record) {
            self.budget
                .exit_rescans_mut()
                .note_loader_witness((record.pid_tgid >> 32) as u32, record.hook_ts_ns);
        }
        if self.loader.loader_records_accepted >= self.publish.counters().loader_hits {
            self.mark_live_loss(
                "live loader discovery",
                "a loader record had no producer-counter authority",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMissingCounterAuthority,
            ));
        };
        self.loader.loader_records_accepted = self.loader.loader_records_accepted.saturating_add(1);
        if record.status_flags & DISCOVERY_STATUS_LOADER_CONTEXT_INVALID != 0 {
            self.reject_loader_record(
                "the kernel rejected a loader context before userspace resolution",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderInvalidContext,
            ));
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let Some(position) = self
            .view_table
            .views()
            .iter()
            .position(|view| view.pid() == pid)
        else {
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            // A late record bound to a recorded proven-ended original by
            // pid and hook time counts exit-only; anything else stays a
            // real loss. Never pid alone (reuse).
            if self.late_loader_record_ended(pid, record.hook_ts_ns) {
                self.reject_loader_record_exit_ended(
                    "a loader hit had no retained process generation",
                );
            } else {
                self.reject_loader_record("a loader hit had no retained process generation");
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderNoRetainedView,
            ));
        };
        let context_id = LoaderContextId::from_case_id(record.case_id);
        let Some(context) = self.loader_registry.context(context_id) else {
            self.reject_loader_record("a loader hit named a retired or unknown context");
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderUnknownContext,
            ));
        };
        let loader = context.spec.loader;
        let view_id = self.view_table.views()[position].id();
        // Dispatch-time scan preparation (maps read/index/charge): failures
        // propagate typed to the batch record arm (`dispatch_one_queued_record`),
        // which owns the per-record settle (fail + generation check + counted
        // gap) exactly as before; only the channel is typed now.
        let maps = Self::read_maps(&self.view_table.views()[position], &mut self.budget).map_err(
            |error| {
                classify_loader_step_error(
                    LoaderStep::Scan,
                    LoaderHelper::TargetRead,
                    format!("{error:#}"),
                )
            },
        )?;
        let index = index_maps_or_refuse(&maps, &mut self.budget).map_err(|error| {
            classify_loader_step_error(
                LoaderStep::Scan,
                LoaderHelper::TargetParse,
                error.to_string(),
            )
        })?;
        if let Err(reason) = self.budget.spend(1) {
            return Err(classify_loader_step_error(
                LoaderStep::Scan,
                LoaderHelper::BudgetCharge,
                reason.to_string(),
            ));
        }
        let Some(mapping) = index.containing(record.table_ptr) else {
            // The same exec transition the identity check below already
            // excuses, one step earlier: replacing the whole image usually
            // leaves the hit's address resolving to *nothing*, not to a moved
            // mapping. The queued `ExecRefresh` rescans this view whole and
            // re-arms it, so the rejection costs the capture no observation —
            // only its causal timing proof — so, exactly as in the identity
            // branch below, it is counted by nothing either.
            // The exec-transition proof scans the snapshot linearly: charge that
            // pass like every other live map iteration. A refused charge leaves
            // the sticky stop for the budget's consumers, exactly as at the
            // drain sink — it never changes this record's rejection.
            self.budget.charge(maps.len() as u64);
            if self.exec_replaced_the_armed_image(&context.spec, view_id, pid, &maps, pending_views)
            {
                self.invalidate_causal_timing();
            } else if self.exit_proven(view_id) {
                // The hook's process provably ended: the unmapped address
                // is exit fallout, counted exit-only with the live loss
                // kept.
                self.reject_loader_record_exit_ended(
                    "a loader hook address no longer resolved to a mapping",
                );
            } else {
                self.reject_loader_record("a loader hook address no longer resolved to a mapping");
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMissingMapping,
            ));
        };
        if context.spec.view != view_id
            || context
                .spec
                .mapping
                .as_ref()
                .is_some_and(|expected| expected != mapping)
        {
            // A same-object remap can only be explained by an actual matching
            // EXEC in this dispatched record vector. The hit stays rejected,
            // but its loss decision waits until that vector is complete.
            let same_object_remapped = context.spec.view == view_id
                && context
                    .spec
                    .mapping
                    .as_ref()
                    .is_some_and(|expected| same_object_remapped(expected, mapping));
            if same_object_remapped {
                self.invalidate_causal_timing();
                deferred_mismatches.push(view_id);
            } else {
                self.reject_loader_record(
                    "a loader hit failed generation, mapping, identity, or hook-IP validation",
                );
            }
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderMismatchedMapping,
            ));
        }
        // Loader-scoped: this record validates its own loader identity;
        // an unrelated pinned object changing elsewhere does not reject it.
        if !self
            .publish
            .pinned()
            .check_object_unchanged(loader)
            .unwrap_or(false)
            || self
                .publish
                .pinned()
                .summary(loader)
                .is_none_or(|summary| summary.key != ObjectKey::of(mapping))
        {
            self.reject_loader_record(
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderPinnedIdentityMismatch,
            ));
        }
        let validation = validate_loader_record_context(
            &mut self.loader_registry,
            terminal_owner,
            record,
            self.view_table.views()[position].id(),
            loader,
            mapping,
        );
        if validation.is_err() {
            self.mark_live_loss(
                "live loader discovery",
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::LoaderValidationFailure,
            ));
        }

        let key = PendingLoaderScanKey {
            view: view_id,
            context: context_id,
        };
        // Actual validated loader work owns the scan now, including the
        // RT_ADD path's existing deferred memory scan. No duplicate catch-up.
        self.loader.pending_loader_arm_scans.remove(&key);
        if matches!(record.announced_count, 1 | 2) {
            self.defer_loader_memory_scan(key, record.hook_ts_ns, record.announced_count);
            let result = self.process_validated_loader_scan(
                position,
                context_id,
                Some(record.hook_ts_ns),
                None,
                terminal_owner,
                &terminal_exports,
                LoaderScanMode::MetadataOnly,
                session,
                additions_allowed,
                pending_views,
                Some(LoaderHitClass::Announced(record.announced_count)),
            );
            match result {
                Ok(DiscoveryRecordOutcome::LoaderScanDeferred) => {
                    // The key was already deferred above: nothing to re-park
                    // (a re-insert would add it twice), just the counted gap.
                    if let Some(reason) = self.budget.stopped_now() {
                        self.settle_pending_loader_scan(
                            key,
                            &format!(
                                "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                            ),
                            false,
                        );
                    }
                    self.file_handles_wait_gap();
                    Ok(DiscoveryRecordOutcome::LoaderScanDeferred)
                }
                Ok(outcome) => {
                    if let Some(reason) = self.budget.stopped_now() {
                        self.settle_pending_loader_scan(
                            key,
                            &format!(
                                "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                            ),
                            false,
                        );
                    }
                    Ok(outcome)
                }
                Err(per_process @ LoaderStepError::PerProcess(_)) => {
                    // The deferred key settles here (exit-only on proven
                    // exit, loss otherwise); the record itself propagates
                    // typed to the batch record arm, which owns the
                    // per-record settle exactly as before.
                    let ended = self.exit_proven(view_id);
                    self.settle_pending_loader_scan(
                        key,
                        "a deferred loader memory scan failed during export-hook preparation",
                        ended,
                    );
                    Err(per_process)
                }
                Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),
            }
        } else {
            let resolving = self.loader.pending_loader_scans.remove(&key);
            let resolving_pending = resolving.is_some();
            let resolving_kind = resolving.map(|(_, announced)| announced);
            let result = self.process_validated_loader_scan(
                position,
                context_id,
                Some(record.hook_ts_ns),
                None,
                terminal_owner,
                &terminal_exports,
                LoaderScanMode::Memory,
                session,
                additions_allowed,
                pending_views,
                Some(LoaderHitClass::Consistent {
                    resolving: resolving_kind,
                }),
            );
            match result {
                Ok(DiscoveryRecordOutcome::LoaderScanDeferred) => {
                    if resolving_pending && let Some(reason) = self.budget.stopped_now() {
                        self.record_pending_loader_scan_loss(&format!(
                            "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                        ));
                    }
                    // Re-park only this context: the resolving stamps when
                    // the scan took some, else the record itself for the
                    // next pass. Either way the work is preserved exactly
                    // once, with its counted gap.
                    match resolving {
                        Some(stamps) => {
                            self.loader.pending_loader_scans.insert(key, stamps);
                        }
                        None => {
                            self.prepend_pending_records(vec![QueuedDiscoveryRecord {
                                record: *record,
                                terminal_owner,
                                terminal_exports,
                            }]);
                        }
                    }
                    self.file_handles_wait_gap();
                    Ok(DiscoveryRecordOutcome::LoaderScanDeferred)
                }
                Ok(outcome) => {
                    if resolving_pending && let Some(reason) = self.budget.stopped_now() {
                        self.record_pending_loader_scan_loss(&format!(
                            "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                        ));
                    }
                    Ok(outcome)
                }
                Err(per_process @ LoaderStepError::PerProcess(_)) => {
                    if resolving_pending {
                        // A zero-state scan that failed after its process
                        // provably ended counts exit-only, but the
                        // RT_CONSISTENT code may have run, so the live loss
                        // is kept. Anything else is a counted loss gap.
                        if self.exit_proven(view_id) {
                            self.record_pending_loader_scan_end_with_live_loss(
                                "a zero-state opportunity did not complete its deferred loader memory scan",
                            );
                        } else {
                            self.record_pending_loader_scan_loss(
                                "a zero-state opportunity did not complete its deferred loader memory scan",
                            );
                        }
                    }
                    // The record itself propagates typed to the batch record
                    // arm (fail + generation check + counted gap).
                    Err(per_process)
                }
                Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),
            }
        }
    }

    /// True only when `/proc/PID/exe` provably has no target — `read_link`
    /// fails with `NotFound` (kernel thread, zombie, already-exited). A
    /// target, or any other error (permissions etc.), falls through to the
    /// normal locator path, which reports today's failure unchanged.
    /// Maps-emptiness is never consulted: transient-empty maps must never
    /// classify a live process.
    pub(in crate::discovery::engine) fn loader_exe_is_gone(pid: u32) -> bool {
        matches!(
            std::fs::read_link(format!("/proc/{pid}/exe")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Protects the retained view owning a loader context. Reports whether
    /// the ownership narrowed to a retained view at all.
    pub(in crate::discovery::engine) fn protect_loader_owner(
        &self,
        context: LoaderContextId,
        pids: &mut BTreeSet<u32>,
    ) -> bool {
        self.loader_registry
            .context(context)
            .and_then(|context| {
                self.view_table
                    .views()
                    .iter()
                    .find(|view| view.id() == context.spec.view)
            })
            .is_some_and(|view| {
                pids.insert(view.pid());
                true
            })
    }

    pub(in crate::discovery::engine) fn settle_deferred_loader_mismatches(
        &mut self,
        deferred_mismatches: Vec<ProcessViewId>,
        exec_refresh_views: &BTreeSet<ProcessViewId>,
    ) {
        for view in deferred_mismatches {
            self.settle_deferred_loader_mismatch(view, exec_refresh_views);
        }
    }

    pub(in crate::discovery::engine) fn settle_deferred_loader_mismatch(
        &mut self,
        view: ProcessViewId,
        exec_refresh_views: &BTreeSet<ProcessViewId>,
    ) {
        if !exec_refresh_views.contains(&view) {
            self.reject_loader_record(
                "a loader hit failed generation, mapping, identity, or hook-IP validation",
            );
        }
    }
}
