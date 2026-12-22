//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the inventory tick's own marks.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(super) struct TickState {
    /// Inventory refresh ticks so far: one bounded incomplete-scan retry
    /// is spent per tick, however many rescans the tick runs.
    pub(super) inventory_tick_serial: u64,
    /// Views the owned-child priority deferred last tick: they arm
    /// normally this tick, so a repeatedly-rescheduled child cannot
    /// starve provider-free descendants. Recomputed every tick arm pass.
    pub(super) child_priority_spared: BTreeSet<ProcessViewId>,
    /// Test-only kill switch for the unchanged-tick candidate fast path.
    /// The equivalence twin compares both modes engine against engine.
    #[cfg(test)]
    pub(super) disable_empty_tick_fast_path_for_test: bool,
    /// Test-only staging: latch the committed pin-set changed flags between
    /// the tick's First and Final candidate builds, exactly as a
    /// between-builds `check_unchanged` detection would. The reuse twin
    /// arms this on both engines to prove the fence sees the latch.
    #[cfg(test)]
    pub(super) latch_pinned_changed_between_builds_for_test: bool,
    /// Set while an inventory tick runs. A tick's own leftover-record passes
    /// dispatch normally; only live-batch dispatch parks a pressure head, so
    /// a service pass can never nest inside the tick it is servicing.
    pub(super) in_refresh_tick: bool,
    /// Refreshed views a spent tick deep-scan quantum deferred, still owed
    /// their rescan, and the deferral records announced for them. A
    /// deferral postpones a rescan with its request retained; it is a gap
    /// only when that rescan never completes. At capture end the records
    /// stand while any view is still owed and are withdrawn otherwise.
    /// Keyed by the view's allocation, not its pid or reusable id, so a
    /// later view that reuses either never settles a deferral.
    pub(super) quantum_deferred_views: Vec<(ProcessViewId, ViewAdmission)>,
    /// A deferred view left before its rescan: that rescan can never
    /// run, so the records stand for the rest of the capture. Owed
    /// entries for such views are folded into this flag, which keeps
    /// the owed list bounded by the retained views.
    pub(super) quantum_deferral_unsettled: bool,
    pub(super) quantum_deferral_records: Vec<Skipped>,
    /// Test-only seam: skip the tick-tail loader-arm phase, simulating
    /// the production tick whose tail never runs (additions blocked,
    /// frame exhausted). Lets the B1 red twins construct the
    /// no-follow-up tick deterministically: admission commits, but no
    /// post-push apply follows.
    #[cfg(test)]
    pub(super) skip_tick_arm_for_test: bool,
}
