//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the live frame's budget, deferrals and held records.

use super::*;

mod live_frame;

owned_state! {
    pub(in crate::discovery::engine) struct FrameState {
        /// The last frame collect stopped at the shared allowance with the
        /// queue not observed empty. Sticky until the scheduler takes it: a
        /// set flag schedules backlog service instead of a full sleep.
        frame_fresh_blocked: bool,
        /// Diagnostic high-water mark of held ordinary discovery records
        /// (pending plus terminal plus in-flight batch records). Never evidence.
        discovery_held_high_water: usize,
        /// The records the running pause-owned batch was handed.
        held_records: BTreeSet<(u64, u64, u8)>,
        /// A live frame's work budget (H-1); `LIVE_FRAME_WORK_BUDGET_NS` except
        /// in unit tests.
        frame_work_budget_ns: u64,
        /// When the running live frame's work budget ends; `None` outside a
        /// live frame (pause cycles, terminal drains and startup run unbounded).
        frame_deadline_ns: Option<u64>,
        /// Set when this live frame deferred work to the next one.
        frame_deferred: bool,
        /// Live frames that deferred work (F4): scheduling evidence.
        frame_deferrals: u64,
        /// Consecutive live frames that ended with work deferred (H-1). A
        /// deferred frame skips its inventory tick, and a tick whose candidate
        /// build outlasts the frame budget defers its arming, so a host whose
        /// record inflow or build cost exceeds one frame's budget would never
        /// run a complete tick: no newcomer admitted, no late provider armed,
        /// no settled request freed. Bounded by `MAX_DEFERRED_LIVE_FRAMES`.
        deferred_live_frames: u64,
        /// Inventory ticks the starvation bound ran past a deferral (evidence).
        starvation_ticks: u64,
        /// Set while a starvation-bound tick runs: views that still-queued
        /// records name are shielded from refresh and retirement, exactly as
        /// behind a parked pressure prefix.
        starvation_tick_active: bool,
        /// Per-ring submitted totals from the `PRODUCED` map, stashed beside
        /// the userspace readings: the kernel half of the ring cross-check.
        produced: ProducedSnapshot,
        /// Userspace ring readings stashed by the capture loop from the
        /// session's drains (consumed totals, ring positions) for the
        /// per-ring cross-check. Unknown until the first note.
        ring_consumed: crate::ring_accounting::RingConsumed,
        ring_positions: crate::ring_accounting::RingPositions,
    }
}

impl FrameState {
    /// When the running live frame must stop, if one runs.
    pub(in crate::discovery::engine) fn deadline(&self) -> Option<u64> {
        self.frame_deadline_ns
    }

    /// A live frame runs.
    pub(in crate::discovery::engine) fn is_live(&self) -> bool {
        self.frame_deadline_ns.is_some()
    }

    /// The work budget of one frame.
    pub(in crate::discovery::engine) fn work_budget_ns(&self) -> u64 {
        self.frame_work_budget_ns
    }

    /// This frame left work for a later one.
    pub(in crate::discovery::engine) fn is_deferred(&self) -> bool {
        self.frame_deferred
    }

    /// Frames that left work for a later one.
    pub(in crate::discovery::engine) fn deferrals(&self) -> u64 {
        self.frame_deferrals
    }

    /// A collect did or did not stop at the shared allowance.
    pub(in crate::discovery::engine) fn note_fresh_blocked(&mut self, blocked: bool) {
        self.frame_fresh_blocked = blocked;
    }

    /// The last collect stopped at the shared allowance.
    pub(in crate::discovery::engine) fn fresh_blocked(&self) -> bool {
        self.frame_fresh_blocked
    }

    /// Takes the fresh-blocked mark for the scheduler.
    pub(in crate::discovery::engine) fn take_fresh_blocked(&mut self) -> bool {
        std::mem::take(&mut self.frame_fresh_blocked)
    }

    /// These records were handed over by a pause stop.
    pub(in crate::discovery::engine) fn hold_records(&mut self, records: BTreeSet<(u64, u64, u8)>) {
        self.held_records = records;
    }

    /// No record in hand comes from a pause stop.
    pub(in crate::discovery::engine) fn release_held_records(&mut self) {
        self.held_records.clear();
    }

    /// The records a pause stop handed over.
    pub(in crate::discovery::engine) fn held_records(&self) -> &BTreeSet<(u64, u64, u8)> {
        &self.held_records
    }

    /// `held` records were in hand at once.
    pub(in crate::discovery::engine) fn note_held(&mut self, held: usize) {
        self.discovery_held_high_water = self.discovery_held_high_water.max(held);
    }

    /// So many live frames in a row blocked the inventory tick that it must
    /// run now.
    pub(in crate::discovery::engine) fn is_starved(&self) -> bool {
        self.deferred_live_frames >= MAX_DEFERRED_LIVE_FRAMES
    }

    /// The forced inventory tick of a starved frame runs.
    pub(in crate::discovery::engine) fn in_starvation_tick(&self) -> bool {
        self.starvation_tick_active
    }

    /// A starved frame runs its forced tick without the time budget. The
    /// operator-stop check stays. Returns the lifted deadline.
    pub(in crate::discovery::engine) fn begin_starvation_tick(&mut self) -> Option<u64> {
        self.starvation_ticks = self.starvation_ticks.saturating_add(1);
        self.starvation_tick_active = true;
        self.frame_deadline_ns.replace(u64::MAX)
    }

    /// The forced tick ended: its deadline is back and the count restarts.
    pub(in crate::discovery::engine) fn end_starvation_tick(&mut self, deadline: Option<u64>) {
        self.frame_deadline_ns = deadline;
        self.starvation_tick_active = false;
        self.deferred_live_frames = 0;
    }

    /// A live frame ended; `blocked` says whether it blocked the tick.
    pub(in crate::discovery::engine) fn note_live_frame(&mut self, blocked: bool) {
        self.deferred_live_frames = if blocked || self.frame_deferred {
            self.deferred_live_frames.saturating_add(1)
        } else {
            0
        };
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            frame_fresh_blocked: false,
            discovery_held_high_water: 0,
            held_records: BTreeSet::new(),
            #[cfg(not(test))]
            frame_work_budget_ns: LIVE_FRAME_WORK_BUDGET_NS,
            #[cfg(test)]
            frame_work_budget_ns: if crate::test_support::runs_live_cells() {
                LIVE_FRAME_WORK_BUDGET_NS
            } else {
                u64::MAX
            },
            frame_deadline_ns: None,
            frame_deferred: false,
            frame_deferrals: 0,
            deferred_live_frames: 0,
            starvation_ticks: 0,
            starvation_tick_active: false,
            produced: ProducedSnapshot::default(),
            ring_consumed: crate::ring_accounting::RingConsumed::default(),
            ring_positions: crate::ring_accounting::RingPositions::default(),
        }
    }
}
