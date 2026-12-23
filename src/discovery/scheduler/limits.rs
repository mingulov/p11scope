//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The fixed numbers of the discovery scheduler: what one pass may take.
//! split-from: src/discovery/scheduler.rs

/// Bound for the lifecycle/loader refresh-request queue: one entry per
/// process-view slot, so queued work can never exceed what the capture
/// could admit. Excess requests are dropped with explicit truncation
/// evidence. Provisional — ratify by measurement.
pub(crate) const MAX_PENDING_REFRESH: usize = 256;

/// Reconciliation cadence: every Nth over-cap inventory pass runs the
/// bounded maps slice; the passes between serve queued and rotated work
/// without reading maps. Ratified at 2 by the unparked-head settle
/// measurement (round 2): at 4, sweeps average ~4 of the eviction
/// budget and 256 owned cannot settle within the guard; the slice,
/// eviction budget and cooldown are unchanged, only sweeps run twice as
/// often. The 256 view cap and the 120 s guard stay as they are.
pub(crate) const RECONCILE_EVERY_N_OVER_CAP_PASSES: u64 = 2;

/// Under-cap polling cadence: every Nth under-cap inventory tick runs a
/// polling round. Kept at the old value 4, decoupled from the over-cap
/// reconcile cadence: under-cap captures have no eviction pressure, so
/// they keep their historical I/O rate (round 3, I1).
pub(crate) const UNDER_CAP_POLL_EVERY_N_TICKS: u64 = 4;

/// Reconcile slice size: at most this many maps snapshots per sweep.
/// Provisional — ratify by measurement.
pub(crate) const RECONCILE_SLICE_PIDS: usize = 64;

/// Wall-time quantum for one reconcile slice, in nanoseconds. The slice
/// stops before a read that would exceed it; the remainder defers to the
/// next sweep with explicit evidence. Provisional — ratify by measurement.
pub(crate) const RECONCILE_QUANTUM_NS: u64 = 50_000_000;

/// Exploratory rotation: at most this many provider-free views are evicted
/// per reconcile pass to make room for rarity-selected newcomers. Ordinary
/// passes never evict, so steady-state ticks displace nothing. Raised to 32
/// by the unparked-head settle measurement (round 2): at 16, the fattest
/// admission gates pin at the cap (12 of 68 busy gates admit exactly 16)
/// while sweeps average ~4, so the cap binds burst throughput without
/// binding steady state; 32 still displaces at most an eighth of a full
/// capture per pass. The 256 view cap, the 120 s guard, the slice, the
/// per-tick admission bound and the cooldown stay as they are.
pub(crate) const MAX_EXPLORATORY_EVICTIONS_PER_PASS: usize = 32;

/// Eviction cooldown: a pid evicted as exploratory is ineligible for
/// re-selection for this many reconcile sweeps, so rotation walks forward
/// through the unscanned set instead of churning between two same-rarity
/// subsets. Event-driven refresh requests bypass the cooldown.
/// Provisional — ratify by measurement.
pub(crate) const RECONCILE_EVICTION_COOLDOWN_SWEEPS: u64 = 2;

/// Per-tick admission bound: at most this many new process views are
/// deep-scanned on one inventory tick, under or over the cap. Excess
/// newcomers defer to the next tick with explicit evidence; queued
/// event-driven work for them is retained, never dropped.
/// Provisional — ratify by measurement.
pub(crate) const MAX_NEW_VIEWS_PER_TICK: usize = 64;

/// Bounded newcomer share of one admission tick's window: newcomers take
/// up to this many of the tick's admitted batch — on free ticks the
/// candidates absent from the previous tick's enumeration (see
/// `note_enumeration`), on scarce ticks the pending pids whose refresh
/// request is newer than the previous tick (see
/// `scarce_window_pending_newcomers_first`) — and the rest of the batch
/// serves backlog in rotation order. Either class fills batch slots the
/// other cannot use, so a steady newcomer stream delays the backlog but
/// never starves it: the admitted window interleaves both classes
/// (leading with backlog when the previous tick owed it one), so the
/// tick quantum defers both proportionally instead of striking the
/// backlog tail first. Half the tick batch, so a non-empty backlog keeps
/// at least half of each tick's attempts (rounded down), and at least one
/// attempt in every two attempting ticks.
/// Provisional — ratify by measurement.
pub(crate) const MAX_NEWCOMER_ADMISSIONS_PER_TICK: usize = MAX_NEW_VIEWS_PER_TICK / 2;

/// Polling rescans per polling round: at most this many retained
/// exploratory views are queued for a same-tick refresh rescan, so a
/// retained process that gains a provider is re-examined within a finite
/// number of rounds even though it carries no loader context. A round runs
/// on every over-cap reconcile sweep and every fourth under-cap tick; the
/// poll cursor round-robins the eligible set and the tick quantum still
/// bounds the rescan phase. Provisional — ratify by measurement.
pub(crate) const MAX_POLLING_RESCANS: usize = 8;
