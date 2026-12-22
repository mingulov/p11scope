//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the live frame's budget, deferrals and held records.

use super::*;

mod live_frame;

pub(super) struct FrameState {
    /// The last frame collect stopped at the shared allowance with the
    /// queue not observed empty. Sticky until the scheduler takes it: a
    /// set flag schedules backlog service instead of a full sleep.
    pub(super) frame_fresh_blocked: bool,
    /// Diagnostic high-water mark of held ordinary discovery records
    /// (pending plus terminal plus in-flight batch records). Never evidence.
    pub(super) discovery_held_high_water: usize,
    /// The records the running pause-owned batch was handed.
    pub(super) held_records: BTreeSet<(u64, u64, u8)>,
    /// A live frame's work budget (H-1); `LIVE_FRAME_WORK_BUDGET_NS` except
    /// in tests.
    pub(super) frame_work_budget_ns: u64,
    /// When the running live frame's work budget ends; `None` outside a
    /// live frame (pause cycles, terminal drains and startup run unbounded).
    pub(super) frame_deadline_ns: Option<u64>,
    /// Set when this live frame deferred work to the next one.
    pub(super) frame_deferred: bool,
    /// Live frames that deferred work (F4): scheduling evidence.
    pub(super) frame_deferrals: u64,
    /// Consecutive live frames that ended with work deferred (H-1). A
    /// deferred frame skips its inventory tick, and a tick whose candidate
    /// build outlasts the frame budget defers its arming, so a host whose
    /// record inflow or build cost exceeds one frame's budget would never
    /// run a complete tick: no newcomer admitted, no late provider armed,
    /// no settled request freed. Bounded by `MAX_DEFERRED_LIVE_FRAMES`.
    pub(super) deferred_live_frames: u64,
    /// Inventory ticks the starvation bound ran past a deferral (evidence).
    pub(super) starvation_ticks: u64,
    /// Set while a starvation-bound tick runs: views that still-queued
    /// records name are shielded from refresh and retirement, exactly as
    /// behind a parked pressure prefix.
    pub(super) starvation_tick_active: bool,
    /// Per-ring submitted totals from the `PRODUCED` map, stashed beside
    /// the userspace readings: the kernel half of the ring cross-check.
    pub(super) produced: ProducedSnapshot,
    /// Userspace ring readings stashed by the capture loop from the
    /// session's drains (consumed totals, ring positions) for the
    /// per-ring cross-check. Unknown until the first note.
    pub(super) ring_consumed: crate::ring_accounting::RingConsumed,
    pub(super) ring_positions: crate::ring_accounting::RingPositions,
}
