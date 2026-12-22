//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;

impl Engine {
    /// Named-gap backstop for table decodes that never landed: every
    /// reconciled module whose scan attempted a table decode but decoded
    /// zero tables from an object that exports hook entry points, and
    /// which carries no verified-absence row, is owed the scan's own
    /// no-table row at render. A module that was never decoded (initial
    /// exports, loader synthesis, projections) is owed nothing: a gap
    /// for it would be a wrong result. The scan's own exclusions apply:
    /// a module whose decode stopped, exhausted its I/O, read short or
    /// met a refusal keeps its stop row only — a stop proves no absence.
    /// Pure function of live state (no mutation), so repeated evidence
    /// builds cannot duplicate it.
    pub(crate) fn table_gap_backstop_skips(&self) -> Vec<Skipped> {
        self.publish
            .modules
            .iter()
            .filter(|module| {
                module.scanned.table_decode_attempted
                    && module.scanned.tables.is_empty()
                    && !module.scanned.exports.is_empty()
                    && !module.scanned.tables_decode_stopped
            })
            .filter(|module| {
                !self.publish.plan.skipped.iter().any(|skip| {
                    skip.subject == module.scanned.path
                        && skip.reason.contains(NO_TABLE_FOUND_MARKER)
                })
            })
            .map(|module| Skipped {
                subject: module.scanned.path.clone(),
                reason: no_table_found_reason(
                    &module.scanned.path,
                    module.scanned.module_hint.is_some(),
                ),
            })
            .collect()
    }

    /// The memory-scan latch as `capture_facts` publishes it: the
    /// discovery history's, or `gone` while a held exit-rescan record
    /// still latches.
    pub(crate) fn scan_unavailable_now(&self) -> Option<&str> {
        self.publish.discovery.scan_unavailable.as_deref().or(self
            .budget
            .exit_rescans()
            .latches()
            .then_some("gone"))
    }

    /// The live path's `/proc/<pid>/maps` snapshot: the scan path's bounded
    /// reader, refused whole when any ceiling or the batch deadline cuts it
    /// (`read_maps_or_refuse`). Every caller turns `Err` into a refused
    /// record or an unarmed view, never into a decision on a shorter map.
    pub(in crate::discovery::engine) fn read_maps(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<MapEntry>> {
        view.with_filesystem(budget, |filesystem, budget| {
            let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
            read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
                .map_err(|error| error.to_string())
        })
        .map_err(anyhow::Error::msg)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn scan_retained_view(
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
    pub(in crate::discovery::engine) fn scan_retained_view_without_memory(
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

    pub(in crate::discovery::engine) fn defer_loader_memory_scan(
        &mut self,
        key: PendingLoaderScanKey,
        hook_ts_ns: u64,
        announced: u32,
    ) {
        if let Some(pending) = self.loader.pending_loader_scans.get_mut(&key) {
            // One transaction at a time per key: the loader lock serializes
            // a process's map changes, so a second deferral only moves the
            // timestamp. Keep the first announcement.
            pending.0 = pending.0.min(hook_ts_ns);
            return;
        }
        if self.loader.pending_loader_scans.len() == crate::discovery::loader::MAX_LOADER_CONTEXTS {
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
                .loader
                .pending_loader_scans
                .iter()
                .min_by_key(|(key, (hook_ts, _))| (*hook_ts, **key))
                .map(|(key, _)| *key);
            if let Some(victim) = stalest.filter(|victim| {
                self.loader
                    .pending_loader_scans
                    .get(victim)
                    .is_some_and(|(victim_ts, _)| *victim_ts < hook_ts_ns)
            }) {
                self.loader.pending_loader_scans.remove(&victim);
                self.loader
                    .pending_loader_scans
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
        self.loader
            .pending_loader_scans
            .insert(key, (hook_ts_ns, announced));
    }

    pub(in crate::discovery::engine) fn scan_retained_view_with(
        scan: impl FnOnce(&mut DiscoveryCounters) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        let mut counters = DiscoveryCounters::default();
        let result = scan(&mut counters);
        (result, counters)
    }

    pub(in crate::discovery::engine) fn absorb_scan_counters(
        &mut self,
        counters: DiscoveryCounters,
    ) -> Vec<Skipped> {
        self.publish.counters.scan_unavailable = self
            .publish
            .counters
            .scan_unavailable
            .or(counters.scan_unavailable);
        self.publish.counters.scan_ms = self
            .publish
            .counters
            .scan_ms
            .saturating_add(counters.scan_ms);
        self.publish.counters.noise.merge(&counters.noise);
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
    pub(in crate::discovery::engine) fn absorb_watch_scan_counters(
        &mut self,
        counters: DiscoveryCounters,
    ) {
        let unavailable_new =
            counters.scan_unavailable.is_some() && self.publish.counters.scan_unavailable.is_none();
        self.publish.counters.scan_unavailable = self
            .publish
            .counters
            .scan_unavailable
            .or(counters.scan_unavailable);
        self.publish.counters.scan_ms = self
            .publish
            .counters
            .scan_ms
            .saturating_add(counters.scan_ms);
        self.publish.counters.noise.merge(&counters.noise);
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
    pub(in crate::discovery::engine) fn classify_loader_record_scan(
        &mut self,
        view_id: ProcessViewId,
        class: LoaderHitClass,
        retained_before: &[ScannedModule],
        found: &[ScannedModule],
        found_complete: bool,
    ) {
        if !found_complete {
            return;
        }
        let protected = self.loader.paused_loader_views.contains(&view_id)
            && !self.loader.unpaused_loader_views.contains(&view_id);
        if protected {
            self.loader.loader_benign_hits = self.loader.loader_benign_hits.saturating_add(1);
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
            self.loader.loader_benign_hits = self.loader.loader_benign_hits.saturating_add(1);
        }
    }

    /// Metadata-only scans inventory without reading memory: carry each
    /// matched retained module's decoded state (tables, interfaces,
    /// decode-attempt provenance and the decode stop verdict) into its
    /// fresh shell, so replacement by a metadata-only snapshot neither
    /// invents tables nor loses a genuine attempt or its unstopped
    /// verdict. Newly observed modules keep their unattempted shells:
    /// no decode happened for them.
    pub(in crate::discovery::engine) fn restore_retained_decode_state(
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
            module.tables_decode_stopped = current.scanned.tables_decode_stopped;
        }
    }

    /// Test-only scan fault injection (fix3): replaces the just-run scan's
    /// counters and/or result with scripted values, modelling a hard
    /// mid-scan failure after partial evidence was collected. Consumed on
    /// use; inactive unless a test arms it.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn inject_scan_fault_for_test(
        &mut self,
        mut scan_result: Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        mut scan_counters: DiscoveryCounters,
    ) -> (
        Result<(Vec<ScannedModule>, PinnedObjects, bool)>,
        DiscoveryCounters,
    ) {
        if let Some(counters) = self.loader.inject_loader_scan_counters_for_test.take() {
            scan_counters = counters;
        }
        if std::mem::take(&mut self.loader.fail_loader_scan_result_for_test) {
            let reason = self
                .loader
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
    pub(in crate::discovery::engine) fn settle_scan_error(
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
}
