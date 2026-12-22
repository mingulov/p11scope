//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of scope turnover: polling, rotation and exploratory views.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct TurnoverState {
        /// `--max-scan-pids`: how many scope members each scan pass covers.
        max_scan_pids: usize,
        /// Under-cap polling rescans queued (internal evidence).
        polling_rescans_queued: u64,
        /// Pids whose queued refresh is a polling rescan of an unarmed,
        /// provider-free view (F1). A subset of `refresh_requested`: every site
        /// that drops a refresh without a rescan (retirement, link loss, the
        /// idle-tick clear) drops the poll with it, and the settle drops polls
        /// whose rescan failed (already published) or whose view retired first
        /// (nothing to settle). Only a quantum-deferred poll stays pending,
        /// until its retry settles it. Exploratory eviction needs no prune: a
        /// queued refresh makes a view unevictable, so a polled view is never
        /// a victim.
        polled_pids: BTreeSet<u32>,
        /// View IDs that have ever contributed provider evidence (a scan or a
        /// live record observed modules for them). Eviction eligibility needs
        /// this history, not just the current state: the capture budget keys
        /// runtime (non-file-backed) table/interface identities by view ID, and
        /// `scan.rs` offers no per-view scrub — so an ID that ever carried such
        /// evidence must never be recycled into a new generation's scan. Only
        /// never-dirty, currently-empty views rotate. Never cleared: IDs are
        /// reused, and a reused dirty ID stays non-rotatable. Bounded by the
        /// view-ID space.
        exploratory_dirty: BTreeSet<ProcessViewId>,
        /// Actual deep-scan executions driven by discovery and inventory
        /// (initial scans, refresh rescans, new-view admissions, loader
        /// rescans) — the E06 oracle alongside maps bytes, never derived from
        /// them.
        deep_scans: u64,
        /// Initial deep-scan selection over the cap (view-collapse fix1):
        /// the counted gap snapshot from `discover_plan`, stamped into
        /// `DiscoveryEvidence` on every `capture_facts()`. `None` under
        /// the cap, so under-cap documents are unchanged.
        deep_scan_selection: Option<render::DeepScanSelection>,
        /// Cumulative exploratory views evicted by rotation.
        exploratory_evictions: u64,
        /// Cumulative pending newcomers completed without a view by the
        /// probationary probe (Lane-A P3): provider-freedom proven by a
        /// generation-pinned scan, no slot consumed, nothing fabricated.
        probationary_completions: u64,
    }
}

impl TurnoverState {
    /// Sets the per-pass bound on scanned scope members (`--max-scan-pids`).
    pub(in crate::discovery::engine) fn set_scan_limit(&mut self, limit: usize) {
        self.max_scan_pids = limit;
    }

    /// How many scope members one scan pass covers.
    pub(in crate::discovery::engine) fn scan_limit(&self) -> usize {
        self.max_scan_pids
    }

    /// Deep process scans run so far.
    pub(in crate::discovery::engine) fn deep_scans(&self) -> u64 {
        self.deep_scans
    }

    /// One deep process scan ran.
    pub(in crate::discovery::engine) fn note_deep_scan(&mut self) {
        self.deep_scans = self.deep_scans.saturating_add(1);
    }

    /// Which processes the startup scan selected, for the report.
    pub(in crate::discovery::engine) fn deep_scan_selection(
        &self,
    ) -> Option<render::DeepScanSelection> {
        self.deep_scan_selection
    }

    pub(in crate::discovery::engine) fn note_deep_scan_selection(
        &mut self,
        selection: render::DeepScanSelection,
    ) {
        self.deep_scan_selection = Some(selection);
    }

    /// A polling rescan of `pid` was queued.
    pub(in crate::discovery::engine) fn note_polled(&mut self, pid: u32) {
        self.polled_pids.insert(pid);
    }

    /// The poll of `pid` is settled or moot; `true` when one was pending.
    pub(in crate::discovery::engine) fn settle_poll(&mut self, pid: u32) -> bool {
        self.polled_pids.remove(&pid)
    }

    /// Only processes still retained keep a pending poll.
    pub(in crate::discovery::engine) fn retain_polls(&mut self, retained: &BTreeSet<u32>) {
        self.polled_pids.retain(|pid| retained.contains(pid));
    }

    /// Every pending poll is moot.
    pub(in crate::discovery::engine) fn clear_polls(&mut self) {
        self.polled_pids.clear();
    }

    /// One round queued `polls` polling rescans.
    pub(in crate::discovery::engine) fn note_polls_queued(&mut self, polls: u64) {
        self.polling_rescans_queued = self.polling_rescans_queued.saturating_add(polls);
    }

    /// A scan of `view` found a module, so the view is not exploratory.
    pub(in crate::discovery::engine) fn note_evidence(&mut self, view: ProcessViewId) {
        self.exploratory_dirty.insert(view);
    }

    /// A scan under this view number ever found a module.
    pub(in crate::discovery::engine) fn has_evidence(&self, view: ProcessViewId) -> bool {
        self.exploratory_dirty.contains(&view)
    }

    /// `victims` exploratory views were evicted.
    pub(in crate::discovery::engine) fn note_evictions(&mut self, victims: usize) {
        self.exploratory_evictions = self.exploratory_evictions.saturating_add(victims as u64);
    }

    /// One probationary admission completed without a retained view.
    pub(in crate::discovery::engine) fn note_probation_completed(&mut self) {
        self.probationary_completions = self.probationary_completions.saturating_add(1);
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            max_scan_pids: MAX_SCAN_PIDS,
            polling_rescans_queued: 0,
            polled_pids: BTreeSet::new(),
            exploratory_dirty: BTreeSet::new(),
            deep_scans: 0,
            deep_scan_selection: None,
            exploratory_evictions: 0,
            probationary_completions: 0,
        }
    }
}
