//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of scope turnover: polling, rotation and exploratory views.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(super) struct TurnoverState {
    /// `--max-scan-pids`: how many scope members each scan pass covers.
    pub(super) max_scan_pids: usize,
    /// Under-cap polling rescans queued (internal evidence).
    pub(super) polling_rescans_queued: u64,
    /// Pids whose queued refresh is a polling rescan of an unarmed,
    /// provider-free view (F1). A subset of `refresh_requested`: every site
    /// that drops a refresh without a rescan (retirement, link loss, the
    /// idle-tick clear) drops the poll with it, and the settle drops polls
    /// whose rescan failed (already published) or whose view retired first
    /// (nothing to settle). Only a quantum-deferred poll stays pending,
    /// until its retry settles it. Exploratory eviction needs no prune: a
    /// queued refresh makes a view unevictable, so a polled view is never
    /// a victim.
    pub(super) polled_pids: BTreeSet<u32>,
    /// View IDs that have ever contributed provider evidence (a scan or a
    /// live record observed modules for them). Eviction eligibility needs
    /// this history, not just the current state: the capture budget keys
    /// runtime (non-file-backed) table/interface identities by view ID, and
    /// `scan.rs` offers no per-view scrub — so an ID that ever carried such
    /// evidence must never be recycled into a new generation's scan. Only
    /// never-dirty, currently-empty views rotate. Never cleared: IDs are
    /// reused, and a reused dirty ID stays non-rotatable. Bounded by the
    /// view-ID space.
    pub(super) exploratory_dirty: BTreeSet<ProcessViewId>,
    /// Actual deep-scan executions driven by discovery and inventory
    /// (initial scans, refresh rescans, new-view admissions, loader
    /// rescans) — the E06 oracle alongside maps bytes, never derived from
    /// them.
    pub(super) deep_scans: u64,
    /// Initial deep-scan selection over the cap (view-collapse fix1):
    /// the counted gap snapshot from `discover_plan`, stamped into
    /// `DiscoveryEvidence` on every `capture_facts()`. `None` under
    /// the cap, so under-cap documents are unchanged.
    pub(super) deep_scan_selection: Option<render::DeepScanSelection>,
    /// Cumulative exploratory views evicted by rotation.
    pub(super) exploratory_evictions: u64,
    /// Cumulative pending newcomers completed without a view by the
    /// probationary probe (Lane-A P3): provider-freedom proven by a
    /// generation-pinned scan, no slot consumed, nothing fabricated.
    pub(super) probationary_completions: u64,
}
