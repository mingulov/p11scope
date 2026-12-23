//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;

impl Engine {
    pub(in crate::discovery::engine) fn settle_pending_loader_scan(
        &mut self,
        key: PendingLoaderScanKey,
        reason: &str,
        ended: bool,
    ) -> bool {
        if self.loader.pending_loader_scans.remove(&key).is_none() {
            return false;
        }
        if ended {
            self.record_pending_loader_scan_end(reason);
        } else {
            self.record_pending_loader_scan_loss(reason);
        }
        true
    }

    pub(in crate::discovery::engine) fn settle_pending_loader_scans_for_view(
        &mut self,
        view: ProcessViewId,
        reason: &str,
        ended: bool,
    ) {
        let pending: Vec<_> = self
            .loader
            .pending_loader_scans
            .keys()
            .filter(|key| key.view == view)
            .copied()
            .collect();
        for key in pending {
            self.settle_pending_loader_scan(key, reason, ended);
        }
    }

    pub(in crate::discovery::engine) fn settle_all_pending_loader_scans(&mut self, reason: &str) {
        let pending: Vec<_> = self.loader.pending_loader_scans.keys().copied().collect();
        for key in pending {
            self.settle_pending_loader_scan(key, reason, false);
        }
    }

    /// Service order for due loader scans: freshest-first by hook
    /// timestamp, ties by key. Under churn the ledger holds dead scans
    /// ahead of live newcomers; key order would spend the frame budget
    /// on the dead. Freshest-first spends it where the processes are
    /// likeliest alive — one live scan proves the provider file for
    /// every later process mapping it. Keys missing from the ledger
    /// (stale `due` entries) sink below every known one; the service
    /// loop skips them.
    pub(in crate::discovery::engine) fn order_loader_scans_freshest_first(
        pending: &BTreeMap<PendingLoaderScanKey, (u64, u32)>,
        due: &BTreeSet<PendingLoaderScanKey>,
    ) -> Vec<PendingLoaderScanKey> {
        let mut ordered: Vec<PendingLoaderScanKey> = due.iter().copied().collect();
        ordered.sort_by_key(|key| {
            let ts = pending.get(key).map(|(hook_ts_ns, _)| *hook_ts_ns);
            (std::cmp::Reverse(ts), *key)
        });
        ordered
    }

    #[allow(clippy::too_many_arguments)]
    /// Choke point (fix2, ruling 22:15): deferred loader scans never fail
    /// the batch with a per-process error. Every scan/pin/apply failure
    /// degrades to a counted gap (exit-only on proven exit, loss
    /// otherwise); only observer-wide/internal failures return typed
    /// `Err(ObserverFatal)` (a bare `?` on the loader transaction cannot
    /// compile: no `From` impl exists). Pinned by
    /// `loader_error_types_are_split_at_the_boundary`.
    pub(in crate::discovery::engine) fn service_pending_loader_scans(
        &mut self,
        due: BTreeSet<PendingLoaderScanKey>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, ObserverFatal> {
        let mut changed = false;
        let mut required_complete = true;
        for key in Self::order_loader_scans_freshest_first(&self.loader.pending_loader_scans, &due)
        {
            // An earlier fallback can hand off native ownership. The remaining
            // keys keep their original timestamps for the fresh scoped frame.
            if self.retire.barrier_pending() || self.retire.frame_owed() {
                required_complete = false;
                break;
            }
            // H-1: a spent live frame leaves the rest pending; the next
            // frame's fallback pass serves them.
            if self.loader.pending_loader_scans.contains_key(&key) && self.frame_work_exhausted() {
                self.note_frame_deferral();
                break;
            }
            let Some((hook_ts_ns, announced)) = self.loader.pending_loader_scans.remove(&key)
            else {
                continue;
            };
            if let Some(reason) = self.budget.stopped_now() {
                self.record_pending_loader_scan_loss(&format!(
                    "a deferred loader memory scan was unresolved at budget exhaustion: {reason}"
                ));
                required_complete = false;
                continue;
            }
            let context_current = self
                .loader_registry
                .context(key.context)
                .is_some_and(|context| context.spec.view == key.view)
                && !self.loader_registry.is_tombstoned(key.context);
            let position = self
                .view_table
                .views()
                .iter()
                .position(|view| view.id() == key.view);
            let Some(position) = position.filter(|_| context_current) else {
                self.record_pending_loader_scan_loss(
                    "a deferred loader memory scan was unresolved at loader context retirement",
                );
                required_complete = false;
                continue;
            };
            if !self.owned_run.is_paused_batch() {
                self.loader.unpaused_loader_views.insert(key.view);
            }
            // An early fallback scan is interim: the record's own scan at
            // its announcement, and the transaction's completion scan,
            // carry the benign-hit verdicts.
            match self.process_validated_loader_scan(
                position,
                key.context,
                Some(hook_ts_ns),
                None,
                None,
                &[],
                LoaderScanMode::Memory,
                session,
                additions_allowed,
                pending_views,
                None,
            ) {
                Ok(DiscoveryRecordOutcome::LoaderScanDeferred) => {
                    // The table is full for every remaining key too:
                    // re-park this context with its stamps untouched,
                    // file one gap and end the service.
                    self.loader
                        .pending_loader_scans
                        .insert(key, (hook_ts_ns, announced));
                    self.file_handles_wait_gap();
                    required_complete = false;
                    break;
                }
                Ok(outcome) => {
                    changed |= outcome.changed();
                    required_complete &= outcome.required_complete();
                }
                Err(LoaderStepError::PerProcess(gap)) => {
                    // A fallback that failed after its process provably
                    // exited: the exit ended the loader observation the scan
                    // belonged to, so the unresolved scan is a counted
                    // truncation, never a reason to abandon the capture
                    // (`record_pending_loader_scan_end`). With exit unproven
                    // the failure is a counted loss gap (scan failed, exit
                    // not proven), likewise never fatal: an error about one
                    // process must never end the capture (ruling 23:52). The
                    // predicate stays bare and honest (no exit claim without
                    // proof); only the consequence changed. The typed reason
                    // and step detail ride on diagnostics for triage.
                    let reason = if self.exit_proven(key.view) {
                        PerProcessGapReason::Exited
                    } else {
                        PerProcessGapReason::for_unproven(gap.step())
                    };
                    match reason {
                        PerProcessGapReason::Exited => {
                            self.record_pending_loader_scan_end(
                                "a deferred loader memory scan was unresolved at expected process exit",
                            );
                        }
                        _ => {
                            if crate::run::capture_diagnostics_on() {
                                eprintln!(
                                    "p11scope: deferred loader scan failed (counted loss, {reason:?}, {:?}/{:?}): {}",
                                    gap.step(),
                                    gap.helper(),
                                    gap.detail()
                                );
                            }
                            self.record_pending_loader_scan_loss(
                                "a deferred loader memory scan remained unresolved after its one bounded fallback attempt",
                            );
                        }
                    }
                    required_complete = false;
                    continue;
                }
                Err(LoaderStepError::Fatal(fatal)) => {
                    return Err(fatal);
                }
            }
        }
        Ok(DiscoveryRecordOutcome::applied(changed, required_complete))
    }

    /// Whether this scan's outcome owes a table-gap rescan: it decoded
    /// zero tables for a hook-export-bearing module. A first decode proves
    /// no absence — frozen pre-relocation words decode nothing, and neither
    /// do words a racing loader has not relocated yet — so the view
    /// rescans on a later pass instead of keeping its getters-only plan.
    /// Live traces show unheld pre-relocation empties routinely; the hold
    /// widens the window but is not required.
    pub(in crate::discovery::engine) fn table_gap_rescan_owed(modules: &[ScannedModule]) -> bool {
        modules
            .iter()
            .any(|module| module.tables.is_empty() && !module.exports.is_empty())
    }

    /// Whether a scan's rows name a table the program loader had not finished.
    pub(in crate::discovery::engine) fn tables_unfinished(skipped: &[Skipped]) -> bool {
        let reason = unfinished_tables_reason();
        skipped.iter().any(|skip| skip.reason == reason)
    }

    /// Takes this scan's rows about unread tables out of `skipped`, for the
    /// modules the retry will revisit: the rescan re-proves the absence
    /// (filing its own row) or decodes tables, so filing this scan's row now
    /// would strand a stale gap on a healed decode. Exact on subject and
    /// marker, and only for modules the predicate triggers on; every other row
    /// rides. Called only when the retry is actually owed.
    pub(in crate::discovery::engine) fn retract_owed_table_gap_rows(
        skipped: &mut Vec<Skipped>,
        modules: &[ScannedModule],
    ) -> Vec<Skipped> {
        let unfinished = unfinished_tables_reason();
        skipped
            .extract_if(.., |skip| {
                skip.reason.contains(NO_TABLE_FOUND_MARKER)
                    && modules.iter().any(|module| {
                        (module.tables.is_empty() || skip.reason == unfinished)
                            && !module.exports.is_empty()
                            && skip.subject == module.path
                    })
            })
            .collect()
    }
}
