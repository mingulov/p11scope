//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Named-gap backstop for table decodes that never landed: every
    /// reconciled module whose scan attempted a table decode but decoded
    /// zero tables from an object that exports hook entry points, and
    /// which carries no verified-absence row, is owed the scan's own
    /// no-table row at render when its decode finished, or a named
    /// unproven-decode row when it did not (held, re-prove debt or an
    /// unavailable witness prove no absence) — or the not-scanned RX gap
    /// row when the carried file evidence says executable bytes went
    /// unexamined (a suppressed or never-rescanned RX decode must never
    /// render the benign row). A module that was never decoded (initial
    /// exports, loader synthesis, projections) is owed nothing: a gap for
    /// it would be a wrong result. The scan's own exclusions apply: a
    /// module whose decode stopped, exhausted its I/O, read short or met
    /// a refusal keeps its stop row only — a stop proves no absence.
    /// Pure function of live state (no mutation), so repeated evidence
    /// builds cannot duplicate it.
    pub(crate) fn table_gap_backstop_skips(&self) -> Vec<Skipped> {
        self.modules
            .iter()
            .filter(|module| {
                module.scanned.table_decode_attempted
                    && module.scanned.tables.is_empty()
                    && !module.scanned.exports.is_empty()
                    && !module.scanned.tables_decode_stopped
            })
            .filter(|module| {
                !self.plan.skipped.iter().any(|skip| {
                    skip.subject == module.scanned.path
                        && (skip.reason.contains(NO_TABLE_FOUND_MARKER)
                            || reason_is_rx_gap(&skip.reason))
                })
            })
            .map(|module| {
                let hinted = module.scanned.module_hint.is_some();
                // An examined RX surface is not owed a "not scanned" row:
                // the RX gap names a cause the scan already closed. But a
                // decode that never finished (held, re-prove debt, or an
                // unavailable witness) proves no absence either: the scan
                // suppressed its own row, and the backstop must not fill
                // in the verified-absence vocabulary for it.
                let reason = if module.scanned.rx_segment_proof.needs_rx_gap()
                    && !module.scanned.rx_examined
                {
                    rx_gap_reason(
                        module.scanned.rx_segment_proof,
                        &module.scanned.path,
                        hinted,
                    )
                } else if !module.scanned.tables_scan_finished {
                    unproven_decode_reason(&module.scanned.path)
                } else {
                    no_table_found_reason(&module.scanned.path, hinted)
                };
                Skipped {
                    subject: module.scanned.path.clone(),
                    reason,
                }
            })
            .collect()
    }

    /// The memory-scan latch as `capture_facts` publishes it: the
    /// discovery history's, or `gone` while a held exit-rescan record
    /// still latches.
    pub(crate) fn scan_unavailable_now(&self) -> Option<&str> {
        self.discovery.scan_unavailable.as_deref().or(self
            .budget
            .exit_rescans()
            .latches()
            .then_some("gone"))
    }

    /// The live path's `/proc/<pid>/maps` snapshot: the scan path's bounded
    /// reader, refused whole when any ceiling or the batch deadline cuts it
    /// (`read_maps_or_refuse`). Every caller turns `Err` into a refused
    /// record or an unarmed view, never into a decision on a shorter map.
    pub(super) fn read_maps(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<MapEntry>> {
        view.with_filesystem(budget, |filesystem, budget| {
            let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
            read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
        })
        .map_err(anyhow::Error::msg)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn scan_retained_view(
        view: &ProcessView,
        module_hints: &[PathBuf],
        hooks: &HookRegistry,
        budget: &mut CaptureWorkBudget,
        broad_admit: bool,
        stage: &mut crate::timing::StageTimings,
        teardown: &mut TeardownDeferralBudget,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        reserve: Option<&mut crate::fd_budget::FdReserveTick>,
        filing: Filing<'_>,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        Self::scan_retained_view_with(|counters| {
            scan_and_pin_with(
                view,
                module_hints,
                hooks,
                budget,
                counters,
                broad_admit,
                stage,
                teardown,
                cancel,
                scan_process_view,
                reserve,
                filing,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn scan_retained_view_without_memory(
        view: &ProcessView,
        module_hints: &[PathBuf],
        hooks: &HookRegistry,
        budget: &mut CaptureWorkBudget,
        broad_admit: bool,
        stage: &mut crate::timing::StageTimings,
        teardown: &mut TeardownDeferralBudget,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        filing: Filing<'_>,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        Self::scan_retained_view_with(|counters| {
            scan_and_pin_with(
                view,
                module_hints,
                hooks,
                budget,
                counters,
                broad_admit,
                stage,
                teardown,
                cancel,
                scan_process_view_without_memory,
                None,
                filing,
            )
        })
    }

    pub(super) fn defer_loader_memory_scan(
        &mut self,
        key: PendingLoaderScanKey,
        hook_ts_ns: u64,
        announced: u32,
    ) {
        if let Some(pending) = self.pending_loader_scans.get_mut(&key) {
            // One transaction at a time per key: the loader lock serializes
            // a process's map changes, so a second deferral only moves the
            // timestamp. Keep the first announcement.
            pending.0 = pending.0.min(hook_ts_ns);
            return;
        }
        if self.pending_loader_scans.len() == crate::discovery::loader::MAX_LOADER_CONTEXTS {
            // Ledger full under churn: the ledger holds the stalest
            // deferrals — likeliest for processes that already exited —
            // while this arrival is fresh. Evict the stalest entry for
            // an arrival strictly newer than it, so the ledger always
            // holds the freshest bounded window and freshest-first
            // service spends the frame on live processes. The evicted
            // scan counts the same bounded-ledger truncation the dropped
            // arrival would have; only the victim changes. An arrival no
            // newer than everything held drops as before.
            let stalest = self
                .pending_loader_scans
                .iter()
                .min_by_key(|(key, (hook_ts, _))| (*hook_ts, **key))
                .map(|(key, _)| *key);
            if let Some(victim) = stalest.filter(|victim| {
                self.pending_loader_scans
                    .get(victim)
                    .is_some_and(|(victim_ts, _)| *victim_ts < hook_ts_ns)
            }) {
                self.pending_loader_scans.remove(&victim);
                self.pending_loader_scans
                    .insert(key, (hook_ts_ns, announced));
                // Same bounded-ledger truncation as the dropped arrival
                // below, but its own reason: churn-eviction growth and
                // overload-drop growth stay distinguishable in diagnostics.
                self.record_pending_loader_scan_loss(
                    "a deferred loader memory scan exceeded the bounded loader-context ledger; \
                     the stalest entry was evicted for a fresher arrival",
                );
            } else {
                self.record_pending_loader_scan_loss(
                    "a deferred loader memory scan exceeded the bounded loader-context ledger",
                );
            }
            return;
        }
        self.pending_loader_scans
            .insert(key, (hook_ts_ns, announced));
    }

    pub(super) fn settle_pending_loader_scan(
        &mut self,
        key: PendingLoaderScanKey,
        reason: &str,
        ended: bool,
    ) -> bool {
        if self.pending_loader_scans.remove(&key).is_none() {
            return false;
        }
        if ended {
            self.record_pending_loader_scan_end(reason);
        } else {
            self.record_pending_loader_scan_loss(reason);
        }
        true
    }

    pub(super) fn settle_pending_loader_scans_for_view(
        &mut self,
        view: ProcessViewId,
        reason: &str,
        ended: bool,
    ) {
        let pending: Vec<_> = self
            .pending_loader_scans
            .keys()
            .filter(|key| key.view == view)
            .copied()
            .collect();
        for key in pending {
            self.settle_pending_loader_scan(key, reason, ended);
        }
    }

    pub(super) fn settle_all_pending_loader_scans(&mut self, reason: &str) {
        let pending: Vec<_> = self.pending_loader_scans.keys().copied().collect();
        for key in pending {
            self.settle_pending_loader_scan(key, reason, false);
        }
    }

    pub(super) fn scan_retained_view_with(
        scan: impl FnOnce(&mut DiscoveryCounters) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        let mut counters = DiscoveryCounters::default();
        let result = scan(&mut counters);
        (result, counters)
    }

    pub(super) fn absorb_scan_counters(&mut self, counters: DiscoveryCounters) -> Vec<Skipped> {
        self.counters.scan_unavailable =
            self.counters.scan_unavailable.or(counters.scan_unavailable);
        self.counters.scan_ms = self.counters.scan_ms.saturating_add(counters.scan_ms);
        self.counters.noise.merge(&counters.noise);
        // A scan ran: its time and availability feed the published history
        // through the batch tail, so the publication inputs are dirty even
        // when the scan found nothing new.
        self.note_facts_mutated();
        // An acquisition failure has already happened. Keep it even if later
        // inventory construction fails or normal exit suppresses a generic gap.
        for skipped in &counters.object_skips {
            if skipped.reason.starts_with("memory scan refused: ") {
                self.mark_partial(&skipped.subject, &skipped.reason);
            }
        }
        counters.object_skips
    }

    /// Merges a watch scan's counters without dirtying publication:
    /// the scan's telemetry (time, noise) must not invalidate the
    /// loader-plan cache nor force a tail republish every 10 ms. A
    /// harvest of the scan's decoded tables still dirties through
    /// [`Self::harvest_run_learned_tables`] (new plan inputs need a
    /// republish), but only when the store grows, never per scan.
    /// Memory-refused races count per cause in the merged scan noise
    /// (the scan already noted each) and file no gap row: a transient
    /// member's mid-scan exit is already counted exactly as an exit,
    /// and a live member's race retries on backoff. Only a newly
    /// unavailable scan dirties the revision here.
    pub(super) fn absorb_watch_scan_counters(&mut self, counters: DiscoveryCounters) {
        let unavailable_new =
            counters.scan_unavailable.is_some() && self.counters.scan_unavailable.is_none();
        self.counters.scan_unavailable =
            self.counters.scan_unavailable.or(counters.scan_unavailable);
        self.counters.scan_ms = self.counters.scan_ms.saturating_add(counters.scan_ms);
        self.counters.noise.merge(&counters.noise);
        if unavailable_new {
            self.note_facts_mutated();
        }
    }

    /// Classify one accepted loader record's scan for benign-hit
    /// accounting: bump `loader_benign_hits` by exactly one when the scan
    /// proves the hit harmless, else leave the hit unresolved (a gap).
    ///
    /// A hit is harmless when its scan is complete and the mapping diff
    /// shows no provider relevance: no new module (a late provider load
    /// is a true window), and no unexplained close. Every close fires an
    /// RT_DELETE record, so a completion that resolves a delete with
    /// nothing vanished is a transient open-close cycle whose calls are
    /// unknown. Pause proof exonerates regardless of the diff: the child
    /// was stopped while the load happened, so no first call could have
    /// run unobserved. Anything unproven — an incomplete scan, an
    /// unreadable announcement, a new or unclassifiable module, a
    /// same-file double-load transition — stays unresolved.
    ///
    /// Completeness is the scan's own verdict: it already fails closed on
    /// truncating skips, budget stops, new refusals and unavailability.
    /// Benign noise skips (examined objects with no wanted table) must not
    /// disqualify: every ordinary scan records them.
    pub(super) fn classify_loader_record_scan(
        &mut self,
        view_id: ProcessViewId,
        class: LoaderHitClass,
        retained_before: &[ScannedModule],
        found: &[ScannedModule],
        found_complete: bool,
    ) {
        const RT_ADD: u32 = 1;
        const RT_DELETE: u32 = 2;
        if !found_complete {
            return;
        }
        let protected = self.paused_loader_views.contains(&view_id)
            && !self.unpaused_loader_views.contains(&view_id);
        if protected {
            self.loader_benign_hits = self.loader_benign_hits.saturating_add(1);
            return;
        }
        // A same-file second load (notably a `dlmopen` private-namespace
        // double-load) shares its (view, mount namespace, key, path) with
        // the retained first load, so the mapping diff alone sees no change.
        // The second instance owns a distinct session namespace whose first
        // calls before attach went unobserved, so any double-load
        // transition in either direction is a true window, never benign.
        // The count comparison catches what the boolean cannot: a third
        // (or later) same-file load keeps `double_loaded` true on both
        // sides while moving the load count.
        let double_load_transition = found.iter().any(|module| {
            retained_before
                .iter()
                .find(|known| {
                    known.view == module.view
                        && known.mount_namespace == module.mount_namespace
                        && known.key == module.key
                        && known.path == module.path
                })
                .is_some_and(|known| {
                    known.double_loaded != module.double_loaded
                        || known.same_file_loads != module.same_file_loads
                })
        });
        if double_load_transition {
            return;
        }
        let new_provider = found
            .iter()
            .any(|module| is_newly_observed_module(retained_before, module));
        if new_provider {
            return;
        }
        let vanished = retained_before
            .iter()
            .any(|module| !is_still_observed_module(found, module));
        let benign = match class {
            // An open/close notification whose scan shows no change yet:
            // the transaction's completion carries the verdict.
            LoaderHitClass::Announced(RT_ADD) | LoaderHitClass::Announced(RT_DELETE) => !vanished,
            LoaderHitClass::Announced(_) => false,
            LoaderHitClass::Consistent { resolving } => match resolving {
                // A close that removed retained code completed.
                Some(RT_DELETE) => vanished,
                // An open that changed nothing: a failed or refcount open,
                // which fires no RT_ADD of its own.
                Some(RT_ADD) | None => !vanished,
                Some(_) => false,
            },
        };
        if benign {
            self.loader_benign_hits = self.loader_benign_hits.saturating_add(1);
        }
    }

    /// Metadata-only scans inventory without reading memory: carry each
    /// matched retained module's decoded state (tables, interfaces,
    /// decode-attempt provenance and the decode stop verdict) into its
    /// fresh shell, so replacement by a metadata-only snapshot neither
    /// invents tables nor loses a genuine attempt or its unstopped
    /// verdict. Newly observed modules keep their unattempted shells:
    /// no decode happened for them.
    pub(super) fn restore_retained_decode_state(
        found: &mut [ScannedModule],
        retained: &[ReconciledModule],
    ) {
        for module in found.iter_mut() {
            let Some(current) = retained.iter().find(|current| {
                current.scanned.view == module.view
                    && current.scanned.mount_namespace == module.mount_namespace
                    && current.scanned.key == module.key
                    && current.scanned.path == module.path
                    && current.scanned.decoder_abi == module.decoder_abi
            }) else {
                continue;
            };
            module.tables = current.scanned.tables.clone();
            module.interfaces = current.scanned.interfaces.clone();
            module.table_decode_attempted = current.scanned.table_decode_attempted;
            module.tables_scan_finished = current.scanned.tables_scan_finished;
            module.tables_decode_stopped = current.scanned.tables_decode_stopped;
            module.rx_segment_proof = current.scanned.rx_segment_proof;
            module.rx_examined = current.scanned.rx_examined;
        }
    }

    /// Test-only scan fault injection (fix3): replaces the just-run scan's
    /// counters and/or result with scripted values, modelling a hard
    /// mid-scan failure after partial evidence was collected. Consumed on
    /// use; inactive unless a test arms it.
    #[cfg(test)]
    pub(super) fn inject_scan_fault_for_test(
        &mut self,
        mut scan_result: Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        mut scan_counters: DiscoveryCounters,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        if let Some(counters) = self.inject_loader_scan_counters_for_test.take() {
            scan_counters = counters;
        }
        if std::mem::take(&mut self.fail_loader_scan_result_for_test) {
            let reason = self
                .fail_loader_scan_result_reason_for_test
                .take()
                .unwrap_or("test-forced loader scan-result failure");
            scan_result = Err(anyhow!("{reason}"));
        }
        (scan_result, scan_counters)
    }

    /// Settle one failed validated scan (shared by the catch-up and record
    /// arms): classify first, then seal the already-collected counters at
    /// the site (kept evidence) on EVERY arm — per-process failures return
    /// the gap, fatal failures propagate bare. No deferred stash: sealing
    /// before propagation means no later scan, quiesce pass, or terminal
    /// drain can overwrite or strand this scan's evidence.
    pub(super) fn settle_scan_error(
        &mut self,
        error: &anyhow::Error,
        scan_counters: DiscoveryCounters,
    ) -> LoaderStepError {
        let settled = classify_loader_step_error(
            LoaderStep::Scan,
            LoaderHelper::ScanChannel,
            format!("{error:#}"),
        );
        let skipped = self.absorb_scan_counters(scan_counters);
        for skip in skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        settled
    }

    /// Service order for due loader scans: freshest-first by hook
    /// timestamp, ties by key. Under churn the ledger holds dead scans
    /// ahead of live newcomers; key order would spend the frame budget
    /// on the dead. Freshest-first spends it where the processes are
    /// likeliest alive — one live scan proves the provider file for
    /// every later process mapping it. Keys missing from the ledger
    /// (stale `due` entries) sink below every known one; the service
    /// loop skips them.
    pub(super) fn order_loader_scans_freshest_first(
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
    pub(super) fn service_pending_loader_scans(
        &mut self,
        due: BTreeSet<PendingLoaderScanKey>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, ObserverFatal> {
        let mut changed = false;
        let mut required_complete = true;
        for key in Self::order_loader_scans_freshest_first(&self.pending_loader_scans, &due) {
            // An earlier fallback can hand off native ownership. The remaining
            // keys keep their original timestamps for the fresh scoped frame.
            if self.pending_global_retirement.is_some() || self.global_retirement_frame_owed {
                required_complete = false;
                break;
            }
            // H-1: a spent live frame leaves the rest pending; the next
            // frame's fallback pass serves them.
            if self.pending_loader_scans.contains_key(&key) && self.frame_work_exhausted() {
                self.note_frame_deferral();
                break;
            }
            let Some((hook_ts_ns, announced)) = self.pending_loader_scans.remove(&key) else {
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
            let position = self.views.iter().position(|view| view.id() == key.view);
            let Some(position) = position.filter(|_| context_current) else {
                self.record_pending_loader_scan_loss(
                    "a deferred loader memory scan was unresolved at loader context retirement",
                );
                required_complete = false;
                continue;
            };
            if !self.pause_owned_batch {
                self.unpaused_loader_views.insert(key.view);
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
                    self.pending_loader_scans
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
    pub(super) fn table_gap_rescan_owed(modules: &[ScannedModule]) -> bool {
        modules
            .iter()
            .any(|module| module.tables.is_empty() && !module.exports.is_empty())
    }

    /// Withdraw this scan's verified-absence rows for modules the retry
    /// will revisit: the rescan re-proves the absence (filing its own row)
    /// or decodes tables, so keeping this scan's row would strand a stale
    /// gap on a healed decode. Exact on subject and marker, and only for
    /// modules the predicate triggers on; every other row rides. Called
    /// only when the retry is actually owed — an unowed scan keeps its
    /// rows, and exhausted retries fall back to the render backstop.
    pub(super) fn retract_owed_table_gap_rows(
        skipped: &mut Vec<Skipped>,
        modules: &[ScannedModule],
    ) {
        skipped.retain(|skip| {
            !skip.reason.contains(NO_TABLE_FOUND_MARKER)
                || !modules.iter().any(|module| {
                    module.tables.is_empty()
                        && !module.exports.is_empty()
                        && skip.subject == module.path
                })
        });
    }

    /// Pops the next scripted exit answer, if the test armed one. A queued
    /// answer of the other kind is a script/code desync and panics loudly.
    #[cfg(test)]
    pub(super) fn pop_pin_probe_exited(&self) -> Option<Result<bool, String>> {
        let mut script = self.pin_probe_script.borrow_mut();
        match script.front() {
            None => None,
            Some(PinProbeAnswer::Exited(_)) => {
                let Some(PinProbeAnswer::Exited(answer)) = script.pop_front() else {
                    unreachable!("the front was just matched as Exited");
                };
                Some(answer)
            }
            Some(PinProbeAnswer::State(_)) => {
                panic!("pin probe script desync: an exit probe met a queued state answer");
            }
        }
    }

    /// Pops the next scripted generation-state answer, if the test armed
    /// one. A queued answer of the other kind is a script/code desync and
    /// panics loudly.
    #[cfg(test)]
    pub(super) fn pop_pin_probe_state(
        &self,
    ) -> Option<Option<Result<OriginalGenerationState, String>>> {
        let mut script = self.pin_probe_script.borrow_mut();
        match script.front() {
            None => None,
            Some(PinProbeAnswer::State(_)) => {
                let Some(PinProbeAnswer::State(answer)) = script.pop_front() else {
                    unreachable!("the front was just matched as State");
                };
                Some(answer)
            }
            Some(PinProbeAnswer::Exited(_)) => {
                panic!("pin probe script desync: a state probe met a queued exit answer");
            }
        }
    }

    pub(super) fn scan_inventory_views(
        &mut self,
        views: &BTreeSet<ProcessViewId>,
        failure: &str,
        tick_now: &mut TickClock<'_>,
    ) -> InventoryScanOutcome {
        let mut scans = Vec::new();
        let mut failed_pids = BTreeSet::new();
        let mut deferred_pids = BTreeSet::new();
        let mut skipped = Vec::new();
        let ids: Vec<u32> = views.iter().map(|view| view.0).collect();
        let ordered: Vec<ProcessViewId> = self
            .scheduler
            .retained_view_order(&ids)
            .into_iter()
            .map(ProcessViewId)
            .collect();
        for (index, view_id) in ordered.iter().enumerate() {
            // The tick's deep-scan quantum stops the phase before another
            // scan: the current and remaining views defer to the next tick
            // with their refresh requests retained, never dropped. A
            // deferral is not a failure: the rescan never ran, so nothing
            // about the view itself is published, and a polling rescan
            // among them stays pending until its retry settles it (F1).
            if self.scheduler.tick_expired(tick_now()) {
                for id in &ordered[index..] {
                    if let Some(view) = self.views.iter().find(|view| view.id() == *id) {
                        deferred_pids.insert(view.pid());
                    }
                }
                let left = ordered.len() - index;
                let noun = if left == 1 { "view" } else { "views" };
                let record = Skipped {
                    subject: "live discovery tick".into(),
                    reason: format!(
                        "tick deep-scan quantum exhausted; {left} refreshed {noun} deferred to the next tick"
                    ),
                };
                // Fold owed views that are no longer retained: they can
                // never be rescanned.
                let views = &self.views;
                let before = self.quantum_deferred_views.len();
                self.quantum_deferred_views
                    .retain(|(owed, owed_admission)| {
                        views.iter().any(|view| {
                            view.id() == *owed
                                && view.view_admission().same_allocation(owed_admission)
                        })
                    });
                if self.quantum_deferred_views.len() != before {
                    self.quantum_deferral_unsettled = true;
                }
                for id in &ordered[index..] {
                    let admission = self
                        .views
                        .iter()
                        .find(|view| view.id() == *id)
                        .map(ProcessView::view_admission);
                    // A deferred id no retained view backs can never be
                    // rescanned.
                    let Some(admission) = admission else {
                        self.quantum_deferral_unsettled = true;
                        continue;
                    };
                    let known = self
                        .quantum_deferred_views
                        .iter()
                        .any(|(owed, owed_admission)| {
                            owed == id && owed_admission.same_allocation(&admission)
                        });
                    if !known {
                        self.quantum_deferred_views.push((*id, admission));
                    }
                }
                if !self.quantum_deferral_records.contains(&record) {
                    self.quantum_deferral_records.push(record.clone());
                }
                skipped.push(record);
                break;
            }
            let Some(position) = self.views.iter().position(|view| view.id() == *view_id) else {
                // A refresh set can name a view retired after the set was
                // built (stale loader context): skip it and disclose PARTIAL
                // instead of aborting the whole capture.
                let skip = Skipped {
                    subject: format!("process view {}", view_id.0),
                    reason: format!("{failure}: inventory view is no longer retained"),
                };
                self.mark_partial(&skip.subject, &skip.reason);
                skipped.push(skip);
                continue;
            };
            self.scheduler.note_retained_view_attempt(view_id.0);
            let broad_admit = self.broad_admit;
            let cancel = self.cancel_flag.as_deref();
            // The scan takes this mark on entry (see the initial scan).
            let held_pid = self.views[position].pid();
            self.budget
                .set_scan_view_held(self.member_stops.held.contains_key(&held_pid));
            let (scan_result, counters) = Self::scan_retained_view(
                &self.views[position],
                &self.module_hints,
                &self.hooks,
                &mut self.budget,
                broad_admit,
                &mut self.stage_timings,
                &mut self.teardown_deferral,
                cancel,
                None,
                Filing::Acquire(&mut self.handle_table, DeferredReason::Live),
            );
            // 6.14 Option B: learn the refreshed generation's executable.
            elf_needed::learn_view_exe(&mut self.extensive, &self.views[position]);
            self.deep_scans = self.deep_scans.saturating_add(1);
            // A budget wait drops this view's rescan before it commits:
            // its pins stay retained, the refresh pends with its counted
            // gap, and the commit below never sees it — never a
            // downgrade to unknown.
            let waited_for_handles = pins_waited_for_handles_budget(&counters.object_skips);
            let hollow_ending_scan = counters.ending_suppressed_skips > 0;
            let skips_before = skipped.len();
            skipped.extend(self.absorb_scan_counters(counters));
            match scan_result {
                // Completeness never retains here: refreshed views are
                // exec refreshes whose old image may be gone, so absence
                // of the old modules is expected and retention would be
                // unsound; it only schedules an owned member's bounded
                // prompt rescan. The loader path above is where an
                // incomplete scan of a stable generation retains.
                // Replace-always is preserved: whatever the new image
                // holds replaces the old, and the rotation classifier
                // re-reads the outcome — a refreshed view with modules is
                // owned, an empty never-dirty one stays exploratory.
                Ok((modules, pins, complete)) => {
                    if waited_for_handles {
                        drop(pins);
                        let pid = self.views[position].pid();
                        self.request_refresh(pid, crate::attach::monotonic_ns());
                        self.file_handles_wait_gap();
                        // Deliberately `continue`, where the loader
                        // services `break`: this loop serves a
                        // caller-passed snapshot, so each view needs
                        // its own retry registration and outcome row,
                        // and refreshes are latency-sensitive exec
                        // events whose filed rows share without room.
                        // The loader queues persist in engine state,
                        // so ending the service at the first wait
                        // leaves the remainder safely queued.
                        continue;
                    }
                    // An owned member still mapping its provider keeps
                    // its request for another bounded prompt rescan.
                    // A scan that decoded no table for a hook-bearing
                    // module keeps it on the same ground: a first decode
                    // proves no absence (frozen or racing), so the rescan
                    // re-proves it. This scan's absence rows for the owed
                    // modules withdraw (the tail only — sibling views'
                    // rows ride); the rescan files its own, or the render
                    // backstop names the gap if no rescan lands.
                    if self.owe_incomplete_owned_rescan(
                        *view_id,
                        complete,
                        !modules.is_empty(),
                        Self::table_gap_rescan_owed(&modules),
                    ) {
                        let mut owed_tail: Vec<Skipped> = skipped.drain(skips_before..).collect();
                        Self::retract_owed_table_gap_rows(&mut owed_tail, &modules);
                        skipped.extend(owed_tail);
                        let pid = self.views[position].pid();
                        self.request_refresh(pid, crate::attach::monotonic_ns());
                        deferred_pids.insert(pid);
                    }
                    self.note_scan_observed(
                        *view_id,
                        self.views[position].view_admission(),
                        &modules,
                    );
                    // The deferred rescan ran: that exact view allocation
                    // is no longer owed. A rescan that dropped refusals
                    // because the group was already ending did not see
                    // what the deferral postponed, so like a departed
                    // view it folds into the unsettled flag instead.
                    let admission = self.views[position].view_admission();
                    let before = self.quantum_deferred_views.len();
                    self.quantum_deferred_views
                        .retain(|(owed, owed_admission)| {
                            !(owed == view_id && owed_admission.same_allocation(&admission))
                        });
                    if hollow_ending_scan && self.quantum_deferred_views.len() != before {
                        self.quantum_deferral_unsettled = true;
                    }
                    scans.push((*view_id, modules, pins));
                }
                Err(error) => {
                    let pid = self.views[position].pid();
                    // A zombie is an exited generation even when the pin fell
                    // back to /proc identity: silent like a reaped exit
                    // instead of an unreadable-member skip.
                    let gone = process::scan_failure_gone(
                        self.views[position].original_exited() == Ok(true),
                        pid,
                    );
                    failed_pids.insert(pid);
                    let detail = format!("{failure}: {error:#}");
                    skipped.extend(unreadable_member_skip(
                        pid,
                        gone,
                        &detail,
                        &mut self.counters.noise,
                    ));
                }
            }
        }
        (scans, failed_pids, deferred_pids, skipped)
    }

    /// Whether the retained view is pure exploratory ballast: never
    /// contributed provider evidence, contributes none now, and owns no
    /// in-flight work that eviction would strand. Every conjunct is load-
    /// bearing — a view holding modules, loader contexts, pin claims,
    /// scan inputs with modules, selection state, retirement or exit
    /// intents, queued records, or a pending refresh is authoritative or
    /// active, never exploratory. Cgroup admission-ledger entries are the
    /// one exception: they close at eviction like any other removal.
    pub(super) fn exploratory_evictable(&self, id: ProcessViewId) -> bool {
        let Some(view) = self.views.iter().find(|view| view.id() == id) else {
            return false;
        };
        if !view.still_the_same() {
            return false;
        }
        if self.exploratory_dirty.contains(&id) {
            return false;
        }
        // Its manifest getter hooks are its only provider evidence (a
        // static program has no module or loader context): evicting it
        // would leave them attached to a view nobody owns.
        if self.view_getter_contexts.contains_key(&id) {
            return false;
        }
        if self.modules.iter().any(|module| module.scanned.view == id) {
            return false;
        }
        if !self.loader_registry.ids_for_view(id).is_empty() {
            return false;
        }
        if self.pinned.view_claims(id).is_some_and(|claims| {
            !(claims.tables.is_empty() && claims.targets.is_empty() && claims.pins.is_empty())
        }) {
            return false;
        }
        if self
            .scan_inputs
            .get(&id)
            .is_some_and(|input| !input.modules.is_empty())
        {
            return false;
        }
        if self.retirement_intents.contains_key(&id)
            || self.pending_retirements.contains(&id)
            || self.ready_expected_removals.contains(&id)
        {
            return false;
        }
        if self.pending_loader_scans.keys().any(|key| key.view == id) {
            return false;
        }
        let pid = view.pid();
        if self
            .pending_discovery_records
            .iter()
            .any(|queued| (queued.record.pid_tgid >> 32) as u32 == pid)
        {
            return false;
        }
        if self.refresh_queue.contains_key(&pid) {
            return false;
        }
        if self.pending_leader_exit_views.contains(&id)
            || self.counted_leader_exit_views.contains(&id)
        {
            return false;
        }
        if self.expected_target_exit_pending == Some(id) {
            return false;
        }
        if self.selection_claims.keys().any(|key| key.view == id)
            || self.selection_tables.keys().any(|key| key.view == id)
            || self
                .selection_bindings
                .values()
                .any(|binding| binding.view == id)
        {
            return false;
        }
        if self
            .unmatched_leader_exit_events
            .iter()
            .any(|(event_pid, _)| *event_pid == pid)
        {
            return false;
        }
        true
    }

    /// Evictable views in deterministic rotation order: lowest pid first
    /// (view ID breaks ties). Admission prefers the lowest unscanned pid
    /// within a rarity class, and evicted pids cool down before
    /// re-selection, so lowest-first eviction plus the cooldown walks the
    /// whole unscanned set forward instead of churning one subset.
    pub(super) fn exploratory_evictable_views(&self) -> Vec<ProcessViewId> {
        let mut victims: Vec<(u32, ProcessViewId)> = self
            .views
            .iter()
            .filter(|view| self.exploratory_evictable(view.id()))
            .map(|view| (view.pid(), view.id()))
            .collect();
        victims.sort();
        victims.into_iter().map(|(_, id)| id).collect()
    }

    /// One polling round over the enumerated pids (sorted ascending): queue
    /// a bounded number of retained exploratory views — in poll-cursor
    /// order, so the cursor round-robins them — for a same-tick refresh
    /// rescan through the normal replace-always path. Unarmed views would
    /// otherwise never re-scan a process that gains a provider; a found
    /// provider upgrades the view to owned and arms it then. Already-
    /// requested pids are skipped, so event-driven work is never
    /// double-queued. Polling can only add coverage (its targets hold
    /// nothing), never flap owned modules — owned views rely on
    /// event-driven refresh instead. While the enumeration holds unserved
    /// event-driven newcomers (pending refresh, no view yet) polls wait
    /// entirely (Lane-A): queued polls would only consume the capacity
    /// pressure is trying to free — map entries, scan quantum, and
    /// evictable victims. `pids` must be sorted ascending.
    pub(super) fn queue_polling_rescans(&mut self, pids: &[u32]) {
        // H5 pressure: a service pass services already-accepted requests; it
        // never queues optional polls, which would only consume the capacity
        // it is trying to free (and set a frame deferral at a full map).
        if self.pressure_service_active {
            return;
        }
        // Lane-A: the same rationale for pressured ticks. Silent like the
        // pass check: rationing while newcomers are unserved, not overflow.
        // Unenumerated queue entries (stale or foreign EXECs) never block
        // polls; only members of this enumeration do.
        let known: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        if pids
            .iter()
            .any(|pid| self.refresh_queue.contains_key(pid) && !known.contains(pid))
        {
            return;
        }
        let mut polling = 0;
        let mut last_queued = None;
        for pid in self.scheduler.poll_order(pids) {
            if polling >= MAX_POLLING_RESCANS {
                break;
            }
            if self.refresh_queue.contains_key(&pid) {
                continue;
            }
            let retained_exploratory = self
                .views
                .iter()
                .any(|view| view.pid() == pid && self.exploratory_evictable(view.id()));
            if !retained_exploratory {
                continue;
            }
            // Optional polls wait for queue capacity; no producer record was
            // dropped. Keep the cursor after the last admitted poll so this
            // candidate gets its turn when capacity becomes available.
            if self.refresh_queue.len() >= MAX_PENDING_REFRESH {
                self.note_frame_deferral();
                break;
            }
            if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                polling += 1;
                last_queued = Some(pid);
                self.polled_pids.insert(pid);
            }
        }
        if let Some(last) = last_queued {
            self.scheduler.advance_poll_cursor(last);
        }
        // Queuing a poll is not a loss (F1): the rescan either finds the
        // process still provider-free (nothing lost) or finds a provider it
        // gained unwatched, which the scan result publishes precisely.
        self.polling_rescans_queued = self.polling_rescans_queued.saturating_add(polling as u64);
    }

    /// Settles the polling rescans among `scans` (F1): a provider found in a
    /// polled, unarmed view is the one loss polling can reveal, published
    /// once per round; a poll that found nothing publishes nothing. A poll
    /// whose rescan failed was already published by the refresh-failure
    /// path, and a poll whose view retired before its rescan has nothing
    /// left to settle, so both are forgotten, never published here. A poll
    /// the tick quantum deferred never ran, so it stays pending until its
    /// retry settles it — that is why `failed_pids` carries true failures
    /// only, not quantum deferrals.
    pub(super) fn settle_polling_rescans(
        &mut self,
        scans: &[InventoryScan],
        failed_pids: &BTreeSet<u32>,
        removed: &BTreeSet<ProcessViewId>,
    ) {
        let mut gained = false;
        for (view, modules, _) in scans {
            let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
            else {
                continue;
            };
            if self.polled_pids.remove(&pid) && !modules.is_empty() {
                gained = true;
            }
        }
        for pid in failed_pids {
            self.polled_pids.remove(pid);
        }
        for view in removed {
            if let Some(pid) = self
                .views
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
            {
                self.polled_pids.remove(&pid);
            }
        }
        if gained {
            self.mark_live_loss("live discovery rotation", POLLED_PROVIDER_LOSS);
        }
        let retained: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        self.polled_pids.retain(|pid| retained.contains(pid));
    }

    /// Evicts exploratory views outside the retirement transaction: by the
    /// classifier they hold no modules, contexts, claims, or queued work,
    /// so there is nothing to retire — removal drops the view, its pins
    /// (shared objects survive via their other owners in `remove_view`),
    /// its view-scoped scan inputs, and its non-authoritative loader-arm
    /// classifications, then frees the ID for the newcomer admitted into
    /// the freed slot. Admission-ledger and leader-exit settlement mirror
    /// the transaction tail. Categorical evidence only: counts, never pids.
    pub(super) fn evict_exploratory_views(&mut self, victims: &BTreeSet<ProcessViewId>) {
        let victims: BTreeSet<ProcessViewId> = victims
            .iter()
            .copied()
            .filter(|id| self.exploratory_evictable(*id))
            .collect();
        if victims.is_empty() {
            return;
        }
        // Rotation evicts views outside the candidate's `removed` set
        // (they already left `self.views` during selection), so the
        // unchanged-tick gate cannot see the displacement: committed pins
        // no longer match what a rebuild would derive. Force the full path.
        self.plan_rebuild_stable = false;
        #[cfg(test)]
        {
            let logged: Vec<(ProcessViewId, Option<u32>)> = victims
                .iter()
                .map(|id| {
                    let pid = self
                        .views
                        .iter()
                        .find(|view| view.id() == *id)
                        .map(|view| view.pid());
                    (*id, pid)
                })
                .collect();
            for (id, pid) in logged {
                self.record_view_log(ViewLogKind::Evicted, id, pid);
            }
        }
        for id in &victims {
            if let Some(view) = self.views.iter().find(|view| view.id() == *id) {
                self.scheduler.note_evicted(view.pid());
            }
        }
        self.close_cgroup_admissions_at_removal(&victims);
        for id in &victims {
            // Capacity eviction is a management decision even when the
            // victim's generation is unreadable: tracking ends
            // regardless (pins follow views; re-admit re-proves).
            let proof = self
                .retirement_proof_for(*id)
                .unwrap_or(RetirementProof::OperatorRemoval);
            self.pinned.retire_view_only_if_proven_gone(*id, proof);
            self.scan_inputs.remove(id);
        }
        self.loader_contexts
            .retain(|(view, _, _), _| !victims.contains(view));
        // Settle at the last moment before the drop (views and their
        // pidfds are intact until the retain below; nothing above
        // disturbs them): a pending leader-exit assessment can only be
        // answered from the retiring view's own pidfd.
        self.settle_leader_exits_at_removal(victims.iter().copied());
        self.views.retain(|view| !victims.contains(&view.id()));
        for id in &victims {
            self.release_view_id(*id);
        }
        self.exploratory_evictions = self
            .exploratory_evictions
            .saturating_add(victims.len() as u64);
        let max_scan_pids = self.max_scan_pids;
        let noun = if victims.len() == 1 { "view" } else { "views" };
        self.mark_partial(
            "live discovery rotation",
            &format!(
                "exploratory rotation evicted {} provider-free process {noun} to reach unscanned processes (limit {max_scan_pids})",
                victims.len()
            ),
        );
    }

    /// The lowest-pid exploratory view available to a newcomer admission
    /// for `selected` (Lane-A): evictable by the classifier — no evidence,
    /// no contexts, no claims, no queued work and in particular no pending
    /// refresh — outside the parked-prefix shield, and neither the
    /// newcomer's pid nor its request owner's view. Under block-all
    /// protection the shield covers every pid, so no victim exists. The
    /// selected transaction evicts it (P1); the probationary probe runs
    /// only where it finds none (P3, the last resort).
    pub(super) fn find_evictable_victim_for_selected(
        &self,
        selected: u32,
    ) -> Option<ProcessViewId> {
        let owner = self
            .refresh_queue
            .get(&selected)
            .and_then(|request| request.owner);
        self.exploratory_evictable_views().into_iter().find(|id| {
            let Some(view) = self.views.iter().find(|view| view.id() == *id) else {
                return false;
            };
            if view.pid() == selected || Some(*id) == owner {
                return false;
            }
            !self.pressure_view_shielded(view.pid())
        })
    }

    /// Evicts the lowest-pid exploratory view available to a selected
    /// transaction (Lane-A P1) and reports whether a slot freed.
    pub(super) fn evict_one_exploratory_for_selected(&mut self, selected: u32) -> bool {
        let Some(victim) = self.find_evictable_victim_for_selected(selected) else {
            return false;
        };
        self.evict_exploratory_views(&BTreeSet::from([victim]));
        true
    }

    /// Over-cap candidate selection without a full maps sweep (Task 3.1b).
    /// Ordinary passes serve event-driven refresh requests plus a
    /// fairness-rotation window over unscanned pids — no maps reads, so no
    /// budget charge — and defer the rest to the reconciliation sweep with
    /// an exact categorical gap. Every Nth over-cap pass reconciles: one
    /// bounded maps slice after the cursor (wall-time quantum, generation
    /// revalidation of covered retained views) with rarity-ordered
    /// admission inside the slice. Retained views are always desired;
    /// ordinary rotation only fills free view slots and never displaces,
    /// while reconcile passes rotate exploratory (never-owned, currently
    /// empty) views to reach unscanned processes within a finite bound.
    /// Desired pids plus whether this pass evicted: the newcomer ordering
    /// below admits pending waiters first after an eviction, so freed slots
    /// reach event-driven work instead of refilling in rotation order.
    pub(super) fn select_over_cap_desired(&mut self, pids: &[u32]) -> (BTreeSet<u32>, bool) {
        let known: BTreeSet<u32> = self.views.iter().map(|view| view.pid()).collect();
        let enumerated: BTreeSet<u32> = pids.iter().copied().collect();
        let pending: BTreeSet<u32> = enumerated
            .iter()
            .copied()
            .filter(|pid| self.refresh_queue.contains_key(pid))
            .collect();
        let mut desired = known.clone();
        desired.extend(pending.iter().copied());
        let max_scan_pids = self.max_scan_pids;
        let subject = scope_label(&self.scope);
        match self.scheduler.begin_over_cap_pass() {
            InventoryCadence::Ordinary => {
                // Cooling pids sit out the rotation window (queued refresh
                // requests for them still join `desired` via `pending`).
                let exclude: BTreeSet<u32> = known
                    .union(&pending)
                    .copied()
                    .chain(
                        pids.iter()
                            .copied()
                            .filter(|pid| self.scheduler.cooling_down(*pid)),
                    )
                    // Held-back pids waiting for their retry would only be
                    // filtered out of admission: keep their rotation slots.
                    .chain(
                        pids.iter()
                            .copied()
                            .filter(|pid| self.held_back_waiting(*pid)),
                    )
                    .collect();
                // Retired-but-held IDs admit nothing, so they are not free.
                let free_slots = max_scan_pids
                    .saturating_sub(self.views.len())
                    .saturating_sub(self.held_view_id_count());
                let window = DiscoveryScheduler::rotation_window(pids, &exclude, free_slots);
                desired.extend(window.iter().copied());
                let fresh = desired.iter().filter(|pid| !known.contains(pid)).count();
                let retained = known.intersection(&enumerated).count();
                let deferred = enumerated
                    .len()
                    .saturating_sub(retained)
                    .saturating_sub(fresh);
                if deferred > 0 {
                    self.mark_partial(
                        &subject,
                        &format!(
                            "{} processes in scope; live discovery deferred {deferred} unscanned processes to the periodic reconciliation sweep (limit {max_scan_pids})",
                            enumerated.len()
                        ),
                    );
                }
                (desired, false)
            }
            InventoryCadence::Reconcile => {
                // Exploratory rotation: the slice selects into the free
                // slots plus a bounded number of evictable views, then only
                // as many victims as the selection actually needs are
                // evicted. Ordinary passes never reach this arm, so ticks
                // outside reconciliation still displace nothing. Retired-
                // but-held IDs admit nothing, so they are not free.
                let free_slots = max_scan_pids
                    .saturating_sub(self.views.len())
                    .saturating_sub(self.held_view_id_count());
                let evictable = self.exploratory_evictable_views();
                let evict_budget = evictable.len().min(self.scheduler.max_evictions_per_pass());
                let selected = self.reconcile_slice(pids, &known, free_slots + evict_budget);
                // Waiter-driven eviction: viewless enumerated waiters
                // (event-driven refresh requests with no view yet) count
                // as eviction demand even when the slice did not select
                // them, so a waiter outside the current slice still gains
                // room within a sweep instead of waiting for the cursor to
                // wrap all the way around. Demand is one slot per waiter
                // (never double-counting slice-selected waiters), bounded
                // by the eviction budget; cooling waiters sit out (their
                // bounded delay beats evict-rerequest churn), and no
                // waiter's own view is ever a victim (the classifier
                // shields requested pids).
                let selected_set: BTreeSet<u32> = selected.iter().copied().collect();
                let waiter_demand = pending
                    .iter()
                    .filter(|pid| {
                        !known.contains(*pid)
                            && !selected_set.contains(*pid)
                            && !self.scheduler.cooling_down(**pid)
                    })
                    .count();
                let need = selected
                    .len()
                    .saturating_add(waiter_demand)
                    .saturating_sub(free_slots)
                    .min(evict_budget);
                let victims: BTreeSet<ProcessViewId> = evictable.into_iter().take(need).collect();
                // Evicted pids leave the desired set with their views: they
                // were desired as retained views, and re-selecting them as
                // newcomers in the same tick would evict-and-readmit
                // without ever reaching the selected set. They rejoin
                // eligibility when their cooldown expires.
                let victim_pids: BTreeSet<u32> = victims
                    .iter()
                    .filter_map(|id| {
                        self.views
                            .iter()
                            .find(|view| view.id() == *id)
                            .map(|view| view.pid())
                    })
                    .collect();
                self.evict_exploratory_views(&victims);
                // Polling runs after eviction so victims are never polled.
                // `scope_pids` guarantees pid order for the poll cursor.
                self.queue_polling_rescans(pids);
                desired.extend(selected.iter().copied());
                desired.retain(|pid| !victim_pids.contains(pid));
                let fresh = desired.iter().filter(|pid| !known.contains(pid)).count();
                self.mark_partial(
                    &subject,
                    &scan_cap_reason(enumerated.len(), fresh, max_scan_pids, true),
                );
                let cooling = self.scheduler.cooling_len();
                if cooling > 0 {
                    let (noun, verb) = if cooling == 1 {
                        ("process", "is")
                    } else {
                        ("processes", "are")
                    };
                    self.mark_partial(
                        "live discovery rotation",
                        &format!(
                            "{cooling} unscanned {noun} {verb} cooling down after exploratory rotation"
                        ),
                    );
                }
                (desired, !victims.is_empty())
            }
        }
    }

    /// One bounded reconciliation slice: re-read maps for the next slice of
    /// pids after the cursor (wrapping), stopping at the wall-time quantum.
    /// Retained views covered by the slice are generation-revalidated;
    /// eligible unscanned slice pids (cooling-down pids sit out) are
    /// rarity-ordered into the free view slots plus the bounded eviction
    /// allowance the caller folded in.
    /// Returns the selected new pids. The cursor advances past the last pid
    /// read; an incomplete slice publishes its exact coverage gap. Slice
    /// maps bytes are re-read every sweep, never served from a cache: only
    /// stable file-derived facts (pin-keyed ELF/inspection entries) are
    /// cached, never mappings or heap content.
    pub(super) fn reconcile_slice(
        &mut self,
        pids: &[u32],
        known: &BTreeSet<u32>,
        free_slots: usize,
    ) -> Vec<u32> {
        let quantum_ns = self.scheduler.quantum_ns();
        let slice_pids = self.scheduler.slice_pids();
        let order = DiscoveryScheduler::rotated_after(pids, self.scheduler.cursor());
        let start = crate::attach::monotonic_ns();
        let mut slice = MapsSweep::default();
        let mut bufs = MapsReadBuffers::default();
        let mut revalidated = 0u64;
        let mut quantum_stopped = false;
        let mut clock_failed = start.is_none();
        let cold_deadline = std::time::Instant::now() + std::time::Duration::from_nanos(quantum_ns);
        for pid in order.into_iter().take(slice_pids) {
            let elapsed = match (start, crate::attach::monotonic_ns()) {
                (Some(start), Some(now)) => now.saturating_sub(start),
                // No clock, no unbounded slice: defer rather than run blind.
                _ => {
                    clock_failed = true;
                    quantum_ns
                }
            };
            if elapsed >= quantum_ns {
                quantum_stopped = true;
                break;
            }
            if known.contains(&pid)
                && self
                    .views
                    .iter()
                    .filter(|view| view.pid() == pid)
                    .all(|view| view.still_the_same())
            {
                revalidated = revalidated.saturating_add(1);
            }
            let result = std::fs::File::open(format!("/proc/{pid}/maps"))
                .map_err(|error| error.to_string())
                .and_then(|maps| {
                    read_maps_or_refuse_with_buffers(
                        maps,
                        &mut self.budget,
                        crate::attach::monotonic_ns,
                        &mut bufs,
                    )
                });
            slice.record(
                pid,
                complete_maps_snapshot(pid, result, &mut self.budget, cold_deadline),
            );
            self.scheduler.advance_cursor(pid);
        }
        let attempted = slice.attempted();
        let read = slice.read();
        let (slice, unavailable) = slice.into_selection();
        if let Some(skipped) = unavailable {
            self.mark_partial(&skipped.subject, &skipped.reason);
        }
        let enumerated = pids.len();
        if attempted < enumerated {
            let left = enumerated.saturating_sub(attempted);
            let tail = if clock_failed {
                format!("wall clock unavailable, {left} deferred to the next sweep")
            } else if quantum_stopped {
                format!("wall-time quantum exhausted, {left} deferred to the next sweep")
            } else {
                format!("{left} deferred to the next sweep")
            };
            let subject = scope_label(&self.scope);
            self.mark_partial(
                &subject,
                &format!(
                    "reconciliation sweep covered {read} of {enumerated} observed processes and revalidated {revalidated} retained generations; {tail}"
                ),
            );
        }
        // Cooling pids were read (and revalidated when retained) but sit
        // out selection until their cooldown expires, so rotation walks
        // forward instead of churning. Queued refresh requests for them
        // rejoin through the pending set in the caller. Cooled-but-stale
        // pids stay in the pool and sort behind never-evicted pids within
        // their rarity class (fairness tier), so every pid is covered.
        let pool: Vec<(u32, Vec<MapEntry>)> = slice
            .into_iter()
            .filter(|(pid, _)| !known.contains(pid) && !self.scheduler.cooling_down(*pid))
            .collect();
        let stale: BTreeSet<u32> = self.scheduler.stale_pids().into_iter().collect();
        select_rotation_candidates(&pool, free_slots, &stale)
    }

    /// Sentinel view ID for probationary scans (Lane-A P3): never
    /// allocated (the ID space ends at `max_scan_pids`), so a probationary
    /// view consumes no capture slot and registers nowhere. Only its
    /// scan-result emptiness is ever read; modules, pins and the ID itself
    /// are discarded.
    pub(super) const PROBATIONARY_VIEW_ID: ProcessViewId = ProcessViewId(u32::MAX);

    /// Whether this ID names a real process generation. The reserved
    /// owners ([`Self::CARRIED_VIEW_ID`], [`Self::RUN_LEARNED_VIEW_ID`])
    /// and the probationary sentinel are their own typed identities:
    /// they name no generation, never a live or committed view (the
    /// probationary probe opens a transient scratch view under the
    /// sentinel and discards it after the probe), and they must never
    /// be compared as generations. Every currency set and every
    /// staleness check filters through this one predicate, so a stable
    /// reserved row can never read as a lost generation and refuse a
    /// checked-clean admission.
    pub(crate) fn is_process_generation_view(id: ProcessViewId) -> bool {
        id != Self::CARRIED_VIEW_ID
            && id != Self::RUN_LEARNED_VIEW_ID
            && id != Self::PROBATIONARY_VIEW_ID
    }

    /// Probationary provider probe for a pending newcomer with no view slot
    /// and no evictable view anywhere (Lane-A P3, the last resort). Opens
    /// the pid under the sentinel ID — a generation pin that consumes no
    /// capture slot — runs the standard newcomer scan through it, and
    /// reports whether a complete scan proved provider-freedom. The caller
    /// viewless-completes a proven-free request; a provider found, a
    /// refused/partial/truncated scan, an unreadable maps snapshot, an
    /// exited generation, or an exhausted budget all report unproven and
    /// the request defers exactly as before. Budgeted and charged as a deep
    /// scan; later EXECs renew the request's serial, so a torn read can
    /// never complete another generation's work. Returns the verdict plus
    /// the scan's skips.
    pub(super) fn probe_newcomer_provider_free(&mut self, pid: u32) -> (bool, Vec<Skipped>) {
        let view = match ProcessView::open_with_budget(
            Self::PROBATIONARY_VIEW_ID,
            pid,
            &mut self.budget,
        ) {
            Ok(view) => view,
            Err(_) => return (false, Vec::new()),
        };
        if !view.still_the_same() {
            return (false, Vec::new());
        }
        let broad_admit = self.broad_admit;
        // The probationary probe files nothing: proven pins stay as
        // `ProvedEntry`s in a dropped-at-return scratch that builds no
        // entries and inserts no rows. Modules and completeness still
        // flow for the provider-freedom verdict below.
        let cancel = self.cancel_flag.as_deref();
        // The scan takes this mark on entry (see the initial scan).
        let held_pid = view.pid();
        self.budget
            .set_scan_view_held(self.member_stops.held.contains_key(&held_pid));
        let (scan_result, counters) = Self::scan_retained_view(
            &view,
            &self.module_hints,
            &self.hooks,
            &mut self.budget,
            broad_admit,
            &mut self.stage_timings,
            &mut self.teardown_deferral,
            cancel,
            None,
            Filing::Scratch,
        );
        // 6.14 Option B: learn the probationary generation's executable.
        elf_needed::learn_view_exe(&mut self.extensive, &view);
        self.deep_scans = self.deep_scans.saturating_add(1);
        let skipped = self.absorb_scan_counters(counters);
        match scan_result {
            // The completeness flag is load-bearing: a refused, partial or
            // truncated scan yields empty modules without proving anything.
            Ok((modules, _pins, complete)) => (complete && modules.is_empty(), skipped),
            Err(_) => (false, skipped),
        }
    }

    /// Admits one tick's newcomer window: opens, scans, and stages each
    /// admitted pid as an inventory new view. The tick quantum stops
    /// admissions before another scan — the current pid and the rest defer
    /// with their requests retained, never dropped. Both windows interleave
    /// their pending classes — free slots split fresh from backlog under
    /// two cursors, scarce slots split pending fresh from pending backlog
    /// under one and append rotation after both — so a truncated attempt
    /// round defers pending proportionally while rotation waits, and the
    /// backlog keeps progressing under a steady flood. `ledger` carries
    /// the window's classification for the owed ledger. At view capacity
    /// a pressure-selected pid evicts
    /// one guarded exploratory view and retries (Lane-A P1); as the last
    /// resort, a still-unhoused pending newcomer with no evictable view
    /// anywhere completes without a view when a complete probationary scan
    /// proves provider-freedom (Lane-A P3). Returns the staged new views,
    /// the pids to keep queued (failures and deferrals alike), and the
    /// tick's skips. Extracted verbatim from the inventory tick so an
    /// injected clock can expire mid-path; production behavior is unchanged.
    /// Mark a fresh-class pid that was windowed but never attempted to
    /// keep fresh priority on the next scarce tick. The ledger names the
    /// backlog and rotation classes; every other windowed pid was
    /// fresh-class (rotation pids hold no request anyway). Used on every
    /// early exit from the admission window (quantum expiry, capacity
    /// exhaustion) so no exit path silently demotes an unattempted
    /// fresh request by arrival age alone.
    pub(super) fn mark_unattempted_fresh(&mut self, pid: u32, ledger: &AdmissionLedger) {
        let backlog_or_rotation = match ledger {
            AdmissionLedger::Free { backlog } => backlog.contains(&pid),
            AdmissionLedger::Scarce { backlog, rotation } => {
                backlog.contains(&pid) || rotation.contains(&pid)
            }
        };
        if !backlog_or_rotation
            && let Some(request) = self.refresh_queue.get_mut(&pid)
            && !request.fresh_carry_spent
        {
            request.deferred_fresh = true;
        }
    }

    /// Members fully scanned into retained views by [`Engine::discover`]:
    /// the count the carved-out `--cgroup` empty line names. Read at the
    /// empty-plan site only — later ticks admit and retire views.
    pub(crate) fn scanned_view_count(&self) -> usize {
        self.views.len()
    }

    /// Deep-scan executions driven by discovery and inventory (the E06
    /// oracle alongside maps bytes).
    pub fn deep_scans(&self) -> u64 {
        self.deep_scans
    }

    /// Batch-tail publications executed vs skipped as provably redundant.
    /// Current scan-discovered modules reconciled against the
    /// aggregated per-view pins (DEMO-4 scan mint). `self.modules`
    /// is the creation-time snapshot `rebuild_discovered` froze;
    /// in a live `--system` capture it stays empty while passes
    /// maintain `scan_inputs`, so consumers that need *current*
    /// scanned tables read them here, through the same
    /// aggregation + overlay canonicalization + binding steps
    /// `rebuild_discovered` uses.
    pub(crate) fn scan_reconciled_snapshot(&self) -> (Vec<ReconciledModule>, PinnedObjects) {
        let mut scan_modules = Vec::new();
        for input in self.scan_inputs.values() {
            scan_modules.extend(input.modules.clone());
        }
        let (mut pinned, _aggregation_skips) =
            PinnedObjects::aggregate_views(self.scan_inputs.values().map(|input| &input.pins));
        let _ = canonicalize_scanned_overlays(&mut pinned);
        let (modules, _binding_skips) = bind_scanned_modules(&scan_modules, &mut pinned);
        (modules, pinned)
    }
}

pub(super) type InventoryScan = (ProcessViewId, Vec<ScannedModule>, PinnedObjects);

/// Successful scans, pids whose rescan failed (the failure path published),
/// pids whose rescan the tick quantum deferred before it ran (nothing
/// published for the view itself; only the tick-level deferral skip), and
/// the tick's skips. Failed and deferred alike stay queued for retry; only
/// failed ones are settled losses.
pub(super) type InventoryScanOutcome = (
    Vec<InventoryScan>,
    BTreeSet<u32>,
    BTreeSet<u32>,
    Vec<Skipped>,
);

/// One scripted pin-probe answer for `pin_probe_script`, consumed in order
/// by the next probe of the same kind. A probe that meets an answer of the
/// other kind panics: the script no longer matches the code's observation
/// sequence, which is a test bug, never a fallback to the live pin.
#[cfg(test)]
#[derive(Debug)]
pub(crate) enum PinProbeAnswer {
    Exited(Result<bool, String>),
    State(Option<Result<OriginalGenerationState, String>>),
}

/// One scan plus its pins plus whether absence inside it is verified. The
/// `complete` flag is the scan-to-live-candidate boundary: only a memory
/// scan that ran unbounded (no stop before, during or after), refused no
/// new candidate, and emitted no truncating skip may retire previously
/// observed modules by absence. Broadening and pinning run after the
/// snapshot, so their own budget effects never rewrite the scan's verdict.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_and_pin_with(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
    teardown: &mut TeardownDeferralBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    scan: impl FnOnce(
        &ScanRequest<'_>,
        &ProcessView,
        &mut CaptureWorkBudget,
    ) -> std::result::Result<ScanOutcome, String>,
    reserve: Option<&mut crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)> {
    scan_and_pin_with_proof(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        teardown,
        cancel,
        |request, view, budget| {
            scan(request, view, budget).map(|outcome| (outcome, Vec::new(), BTreeSet::new()))
        },
        reserve,
        filing,
    )
    .map(|(modules, pins, complete, _, _)| (modules, pins, complete))
}

/// Rotation's fairness-tiered variant of the selection above: identical
/// grouping, global rarity census, and group order — but within each group
/// the representative is the lowest never-evicted member (falling back to
/// the lowest stale one), and unmapped pids trail fresh-first, pid order
/// within each tier. Rarity still beats pid order across groups, so a rare
/// provider is always reached first; within a class, never-scanned pids
/// beat re-scans, so rotation covers every pid instead of churning the
/// lowest evictees back ahead of higher never-scanned ones. With no stale
/// pids this agrees with `select_deep_scan_candidates` exactly.
pub(super) fn select_rotation_candidates(
    sweep: &[(u32, Vec<MapEntry>)],
    max_pids: usize,
    stale: &BTreeSet<u32>,
) -> Vec<u32> {
    if sweep.len() <= max_pids {
        let mut pids: Vec<u32> = sweep.iter().map(|(pid, _)| *pid).collect();
        pids.sort_unstable();
        return pids;
    }
    let mut groups: BTreeMap<BTreeSet<ObjectKey>, Vec<u32>> = BTreeMap::new();
    let mut unmapped: Vec<u32> = Vec::new();
    for (pid, entries) in sweep {
        let key: BTreeSet<ObjectKey> = entries
            .iter()
            .filter(|entry| is_provider_mapping(entry))
            .map(ObjectKey::of)
            .collect();
        if key.is_empty() {
            unmapped.push(*pid);
        } else {
            groups.entry(key).or_default().push(*pid);
        }
    }
    let mut census: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    for (key, members) in &groups {
        for file in key {
            *census.entry(*file).or_default() += members.len();
        }
    }
    let mut ordered: Vec<(BTreeSet<ObjectKey>, Vec<u32>)> = groups.into_iter().collect();
    for (_, members) in &mut ordered {
        members.sort_unstable();
    }
    ordered.sort_by_key(|(key, members)| {
        let min_global = key
            .iter()
            .map(|file| census[file])
            .min()
            .unwrap_or(usize::MAX);
        (min_global, members.len(), members[0])
    });
    unmapped.sort_unstable();
    // `partition` preserves the sorted order within each tier.
    let (fresh_unmapped, stale_unmapped): (Vec<u32>, Vec<u32>) =
        unmapped.into_iter().partition(|pid| !stale.contains(pid));
    ordered
        .into_iter()
        .map(|(_, members)| {
            members
                .iter()
                .copied()
                .find(|pid| !stale.contains(pid))
                .unwrap_or(members[0])
        })
        .chain(fresh_unmapped)
        .chain(stale_unmapped)
        .take(max_pids)
        .collect()
}

/// Phase-1 maps snapshots, shared with `inspect --system`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MapsSweep {
    pub(super) snapshots: Vec<(u32, MapsSnapshot)>,
}

impl MapsSweep {
    pub(super) fn record(&mut self, pid: u32, result: Result<Vec<MapEntry>, String>) {
        let snapshot = match result {
            Ok(entries) => MapsSnapshot::Read(entries),
            Err(_) => MapsSnapshot::Unavailable,
        };
        self.snapshots.push((pid, snapshot));
    }

    pub(super) fn attempted(&self) -> usize {
        self.snapshots.len()
    }

    pub(super) fn read(&self) -> usize {
        self.snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Read(_)))
            .count()
    }

    pub(super) fn unavailable_skip(&self) -> Option<Skipped> {
        let unavailable = self.attempted() - self.read();
        (unavailable != 0).then(|| Skipped {
            subject: "process maps sweep".into(),
            reason: format!(
                "maps snapshots unavailable for {unavailable} of {} attempted processes; provider presence remains unknown",
                self.attempted()
            ),
        })
    }

    /// Rarity ordering consumes advisory hints only. Unknown snapshots stay
    /// eligible as individual candidates, alongside successful snapshots
    /// with no provider hint. This projection is never mapping or absence
    /// authority: an admitted deep scan acquires its own retained view.
    /// Return the gap with the hints so both callers publish it even when
    /// none of these candidates can receive a deep-scan slot.
    pub(crate) fn into_selection(self) -> (SweepSnapshots, Option<Skipped>) {
        let (hints, _, skipped) = self.into_selection_with_unavailable();
        (hints, skipped)
    }

    /// [`Self::into_selection`] plus the pids whose snapshot was
    /// unavailable: C1b must not read an unavailable snapshot as a process
    /// mapping nothing.
    pub(crate) fn into_selection_with_unavailable(
        self,
    ) -> (SweepSnapshots, BTreeSet<u32>, Option<Skipped>) {
        let skipped = self.unavailable_skip();
        let unavailable: BTreeSet<u32> = self
            .snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Unavailable))
            .map(|(pid, _)| *pid)
            .collect();
        let hints = self
            .snapshots
            .into_iter()
            .map(|(pid, snapshot)| {
                let hints = match snapshot {
                    MapsSnapshot::Read(entries) => entries,
                    MapsSnapshot::Unavailable => Vec::new(),
                };
                (pid, hints)
            })
            .collect();
        (hints, unavailable, skipped)
    }
}

/// Shared initial/reconcile completion. Generic successful empty snapshots
/// stay valid for a noncold leader, but a Z leader needs actual survivor maps.
/// Stopped or unclassifiable rows remain unknown, without uncharged metadata.
pub(super) fn complete_maps_snapshot(
    pid: u32,
    initial: Result<Vec<MapEntry>, String>,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    if matches!(&initial, Ok(maps) if !maps.is_empty()) {
        return initial;
    }
    if let Some(reason) = budget.stopped_now() {
        return Err(reason.into());
    }
    if std::time::Instant::now() >= deadline {
        return Err("cold maps snapshot stage deadline exhausted".into());
    }
    if !process::snapshot_leader_is_zombie(pid, budget, deadline)? {
        return initial;
    }
    // No path below can recover the original empty snapshot on refusal.
    let maps = read_cold_maps_snapshot(pid, budget, deadline)?;
    if maps.is_empty() {
        return Err("cold member maps remain unavailable or empty".into());
    }
    Ok(maps)
}

/// The one loss an under-cap polling rescan can reveal (F1): a provider-free
/// process is never armed for loader events, so a provider it loads is found
/// only by the next poll, and calls to it before then went unobserved. A poll
/// that finds nothing lost nothing and publishes nothing.
pub(crate) const POLLED_PROVIDER_LOSS: &str = "a polling rescan found a provider in a process that was not armed for loader events; calls to it before this rescan were not observed";

pub(super) fn is_still_observed_module(found: &[ScannedModule], module: &ScannedModule) -> bool {
    found.iter().any(|current| {
        current.view == module.view
            && current.mount_namespace == module.mount_namespace
            && current.key == module.key
            && current.path == module.path
            && current.pre_copy_up == module.pre_copy_up
    })
}
