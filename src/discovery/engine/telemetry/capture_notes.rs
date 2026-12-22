//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    /// The live-tail library-handle wait gap: one counted row per
    /// capture (never per record, never per deferral). Live tails share
    /// the live budget reason: the operative clause — budget exhausted,
    /// deferred to the next tick — is what the retry honors. Routed
    /// through `note_object_skips`, which dedupes by exact row and
    /// dirties the publication inputs only when the row is new, so a
    /// full table over many ticks neither grows the gap list nor forces
    /// a republish.
    pub(in crate::discovery::engine) fn file_handles_wait_gap(&mut self) {
        self.note_object_skips(vec![Skipped {
            subject: crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT.into(),
            reason: crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE.into(),
        }]);
    }

    /// Whether the unchanged-tick candidate fast path is disabled. Tests
    /// only: production always takes the fast path on empty inputs. The
    /// per-engine flag drives the equivalence twin; the process-wide
    /// environment variable reruns whole suites against the full path.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn empty_tick_fast_path_disabled(&self) -> bool {
        static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *DISABLED
            .get_or_init(|| std::env::var_os("P11SCOPE_DISABLE_EMPTY_TICK_FAST_PATH").is_some())
            || self.tick.disable_empty_tick_fast_path_for_test
    }

    #[cfg(test)]
    pub(crate) fn set_disable_empty_tick_fast_path_for_test(&mut self, disabled: bool) {
        self.tick.disable_empty_tick_fast_path_for_test = disabled;
    }

    #[cfg(test)]
    pub(crate) fn set_latch_pinned_changed_between_builds_for_test(&mut self, enabled: bool) {
        self.tick.latch_pinned_changed_between_builds_for_test = enabled;
    }

    #[cfg(test)]
    pub(crate) fn set_restage_deferral_between_builds_for_test(
        &mut self,
        subject: &str,
        reason: skip_dedup::DeferralReason,
    ) {
        self.apply_knobs.restage_deferral_between_builds_for_test =
            Some((subject.to_string(), reason));
    }

    /// Records object skips into the capture counters, once per
    /// dedup key and newest text per enrolled shape (the merge's
    /// skip-recording side effect, shared by the full, unchanged
    /// and reused candidate paths).
    pub(in crate::discovery::engine) fn note_object_skips(&mut self, skipped: Vec<Skipped>) {
        attribution::note_all(&skipped);
        for skip in skipped {
            if skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skip) {
                self.note_facts_mutated();
            }
        }
    }

    /// Marks the view dirty when a scan (or a live record application)
    /// observed modules for it. Every scan-result observation site calls
    /// this — initial discovery, refresh rescans, new-view admissions,
    /// loader rescans, live lowering — so the dirty set is complete by
    /// construction within this file, and eviction never needs `scan.rs`
    /// internals to prove an ID evidence-free.
    pub(in crate::discovery::engine) fn note_scan_observed(
        &mut self,
        view: ProcessViewId,
        admission: ViewAdmission,
        modules: &[ScannedModule],
    ) {
        // A rescan may have found a newly mapped getter object.
        self.getter.getter_sites_settled.remove(&view);
        if !modules.is_empty() {
            self.turnover.exploratory_dirty.insert(view);
        }
        if modules.iter().any(|module| module.view == view) {
            // Current, unmerged discovery association for this allocation.
            // The token holds no descriptor and confers no executable proof.
            self.trace.trace_provider_views.insert(view, admission);
        } else {
            self.trace.trace_provider_views.remove(&view);
        }
    }

    /// Mark a pid deferred for handles (fix7, owner 21:10): a
    /// reserve/budget/wait deferral that owes a handles-first retry in
    /// the next round. Stamped with the production mono clock for the
    /// retry-delay measurement (`None` when that read fails: ordering
    /// unaffected, delay unmeasured). Re-deferral restamps: the delay
    /// always measures the latest deferral.
    pub(in crate::discovery::engine) fn note_handles_deferred(&mut self, pid: u32) {
        self.handles
            .handles_deferred
            .insert(pid, crate::attach::monotonic_ns());
    }

    /// Ordinary discovery records this Engine currently holds in userspace:
    /// pending records plus the terminal batch. Measured at tick boundaries
    /// (no batch locals outstanding) it is exact; the run loop uses it to
    /// size staging quanta and readiness against the shared allowance.
    pub(crate) fn discovery_held_len(&self) -> usize {
        self.pending_discovery_records.len().saturating_add(
            self.terminal
                .terminal_batch
                .as_ref()
                .map_or(0, TerminalBatch::len),
        )
    }

    /// A0 lens (R6): every `CaptureHistory` per-ever set of the visible
    /// history. Read-only; O(structures).
    pub(crate) fn memory_history_lens(&self) -> crate::memory_counters::HistoryLens {
        use crate::memory_counters::{
            HEAP_HISTORY_VALUE, HEAP_MAP_ENTRY, HistoryLens, HistoryRows, counter_row,
        };
        use std::mem::size_of;
        let history = self.capture_facts.visible_history();
        HistoryLens {
            rows: HistoryRows {
                modules: counter_row(
                    history.modules.len(),
                    size_of::<(plan::ModuleId, render::DiscoveredModule)>(),
                    HEAP_HISTORY_VALUE,
                ),
                decoded: counter_row(
                    history.decoded.len(),
                    size_of::<DecodedOccurrence>(),
                    HEAP_MAP_ENTRY,
                ),
                surfaces: counter_row(
                    history.surfaces.len(),
                    size_of::<(SurfaceOccurrence, plan::SurfaceSummary)>(),
                    HEAP_HISTORY_VALUE,
                ),
                tables: counter_row(
                    history.tables.len(),
                    size_of::<(TableOccurrence, plan::TableSummary)>(),
                    HEAP_HISTORY_VALUE,
                ),
                skips: counter_row(
                    history.skips.len(),
                    size_of::<(DecodedOccurrence, Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                losses: counter_row(
                    history.losses.len(),
                    size_of::<((String, String), Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                refusals: counter_row(
                    history.refusals.len(),
                    size_of::<(plan::ModuleId, (Skipped, plan::RefusalKind))>(),
                    HEAP_HISTORY_VALUE,
                ),
                lowerings: counter_row(
                    history.lowerings.len(),
                    size_of::<(plan::ModuleId, Skipped)>(),
                    HEAP_HISTORY_VALUE,
                ),
                fallbacks: counter_row(
                    history.fallbacks.len(),
                    size_of::<((u32, u32), render::ManifestObjectFallback)>(),
                    HEAP_HISTORY_VALUE,
                ),
                recorroborated: counter_row(
                    history.recorroborated.len(),
                    size_of::<(plan::ModuleId, Corroboration)>(),
                    HEAP_MAP_ENTRY,
                ),
                conflicted: counter_row(
                    history.conflicted.len(),
                    size_of::<plan::ModuleId>(),
                    HEAP_MAP_ENTRY,
                ),
                scan_gap_tombstones: counter_row(
                    history.scan_gap_tombstones.len(),
                    size_of::<(String, String)>(),
                    HEAP_MAP_ENTRY,
                ),
                corroboration_tombstones: counter_row(
                    history.corroboration_tombstones.len(),
                    size_of::<plan::ModuleId>(),
                    HEAP_MAP_ENTRY,
                ),
                fallback_tombstones: counter_row(
                    history.fallback_tombstones.len(),
                    size_of::<(u32, u32)>(),
                    HEAP_MAP_ENTRY,
                ),
                selection_inventory: counter_row(
                    history.selection_inventory.len(),
                    size_of::<(ExactSelectionTable, Vec<InventorySurfaceKey>)>(),
                    HEAP_HISTORY_VALUE,
                ),
                selection_surfaces: counter_row(
                    history.selection_surfaces.len(),
                    size_of::<InventorySurfaceKey>(),
                    HEAP_MAP_ENTRY,
                ),
                manifest_selection_ordinals: counter_row(
                    history.manifest_selection_ordinals.len(),
                    size_of::<u32>(),
                    0,
                ),
                selections: counter_row(
                    history.selections.len(),
                    size_of::<LiveSelectionTuple>(),
                    HEAP_HISTORY_VALUE,
                ),
                standard_exports: counter_row(
                    history.standard_exports.len(),
                    size_of::<(plan::ModuleId, BTreeSet<StandardExportFact>)>(),
                    HEAP_MAP_ENTRY,
                ),
            },
        }
    }

    /// Userspace-owned discovery items outside the caller's batch locals:
    /// the session FIFO plus Engine pending and terminal holdings. Every
    /// fresh acquisition stops before exceeding the shared allowance minus
    /// this. Staged malformed items hold credits like staged records until
    /// a dequeue transfers them to their accounting boundary.
    pub(in crate::discovery::engine) fn shared_discovery_held(
        &self,
        session: &dyn EngineSession,
    ) -> usize {
        session
            .staged_discovery_len()
            .saturating_add(self.discovery_held_len())
    }

    /// Shared-allowance room for fresh acquisition beside `local` already
    /// pulled batch-local items: the allowance minus staged, Engine-held
    /// and local items. Malformed items pulled into the local batch count
    /// like records until they are accounted.
    pub(in crate::discovery::engine) fn shared_allowance_remaining(
        &self,
        session: &dyn EngineSession,
        local: usize,
    ) -> usize {
        DISCOVERY_HELD_CAP
            .saturating_sub(self.shared_discovery_held(session))
            .saturating_sub(local)
    }

    /// Whether retained discovery work waits between frames: pending or
    /// staged records, a re-parked pressure rotation, or a frame collect
    /// that stopped at the shared allowance. Schedules backlog service
    /// instead of a full sleep.
    pub(crate) fn discovery_backlog_pending(&self, staged_len: usize) -> bool {
        self.retire.pending_global_retirement.is_some()
            || self.retire.global_retirement_frame_owed
            || self.frame.frame_fresh_blocked
            || self.pressure.pressure_rotation_pending
            || !self.pending_discovery_records.is_empty()
            || staged_len > 0
    }

    /// Reservation handle on the Engine's dedicated counter pool. Each
    /// counter capture mints its preparation, stage and read reservers
    /// here; no counter lease comes from another pool.
    pub(crate) fn counter_reserver(&self) -> SemanticResourceReserver {
        self.counter_pool.reserver()
    }

    /// Records quiescence staging hitting the shared discovery allowance
    /// with records still unread in the ring: at least one unit of terminal
    /// work is unfinished. The count is an explicit lower bound — the
    /// remainder stays unread, so it cannot be inventoried — and the strict
    /// lossless verdict must fail on it.
    pub(crate) fn note_quiesced_discovery_overflow(&mut self) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss(
            "terminal discovery quiescence",
            "quiescence staging reached the shared discovery allowance with at least one record still unread; terminal work is unfinished",
        );
    }

    /// Names a capture loop that failed before its stop: the report
    /// still seals what was captured, so the loss is a named gap and
    /// no causal claim spans the failure.
    pub(crate) fn note_capture_loop_failure(&mut self) {
        self.mark_live_loss(
            "capture loop",
            "the live capture loop failed before the stop; the report holds what was captured up to the failure",
        );
    }

    /// Names an owned startup step that failed after probes attached: no
    /// capture loop ever ran, so the loss records the failed step and the
    /// partial report still seals what was captured, with no causal claim
    /// spanning the failure. The caller owns the sentence (profile and
    /// trace seals word it differently); the engine files it verbatim.
    pub(crate) fn note_handoff_failure(&mut self, step: &'static str, reason: &str) {
        self.mark_live_loss(step, reason);
    }

    /// A terminal discovery drain that failed at any stop files
    /// unfinished work and keeps the committed plan: the seal proceeds
    /// from partial state instead of suppressing the report.
    pub(crate) fn note_terminal_discovery_failure(&mut self) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(1);
        self.mark_live_loss(
            "terminal discovery drain",
            "the terminal discovery batch could not be published; terminal work is unfinished",
        );
    }

    /// Name a deferred terminal observer-fatal in the report: the fatal's
    /// identity rides a live-loss row so the sealed partial report names
    /// what ended the run nonzero. The failure itself is counted once by
    /// the accompanying terminal-discovery-failure row; this adds naming,
    /// not a second count.
    pub(crate) fn note_terminal_observer_fatal(&mut self, fatal: &ObserverFatal) {
        self.mark_live_loss(
            "terminal discovery drain",
            &format!("terminal observer fatal, report sealed from partial state: {fatal:#}"),
        );
    }

    /// A terminal events drain that failed at any stop files unfinished
    /// work and keeps what was captured: the seal proceeds from partial
    /// state and the caller fails after publication, so the report names
    /// the gap and the run still exits nonzero.
    pub(crate) fn note_terminal_events_drain_failure(&mut self) {
        self.mark_live_loss(
            "terminal events drain",
            "the terminal events drain failed; the report holds what was captured up to the failure",
        );
    }

    /// A terminal original-root tail drain that failed at any stop files
    /// unfinished work: the seal proceeds with no completed tail and the
    /// caller fails after publication.
    pub(crate) fn note_terminal_original_root_drain_failure(&mut self) {
        self.mark_live_loss(
            "terminal original-root drain",
            "the terminal original-root tail drain failed; the report holds what was captured up to the failure",
        );
    }

    /// An unusable capture stdout the run degraded around (a closed sink
    /// from the start): the other transports still publish, and the
    /// terminal fails after publication so the degraded run exits
    /// nonzero. Transport-only — no observation is lost — so causal
    /// timing stands and only the gap is filed.
    pub(crate) fn note_stdout_unavailable(&mut self) {
        self.mark_partial(
            "capture stdout",
            "capture stdout was unusable; the run continued without it and the report holds what the other transports published",
        );
    }

    /// A terminal provider-identity revalidation whose `fstat` itself
    /// failed: fail closed (the provider counts as changed), file the
    /// unfinished revalidation, and let the caller fail after publication.
    pub(crate) fn note_terminal_identity_check_failed(&mut self) {
        self.pinned().note_check_failed();
        self.mark_partial(
            "provider identity revalidation",
            "the terminal held-fd identity check failed; the provider is treated as changed",
        );
    }

    #[cfg(test)]
    pub(crate) fn discovery_held_high_water_for_test(&self) -> usize {
        self.frame.discovery_held_high_water
    }
}
