//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct ExitTapState {
        /// Tapped `LEADER_EXIT`/`_MAPPINGS` records awaiting transfer to the
        /// process tracker, in dispatch order. Bounded: past
        /// [`crate::history::EXIT_TAP_QUEUE_LIMIT`] an incoming tap for an
        /// already-queued pid replaces that pid's oldest tap (kept, not
        /// counted — nothing is lost), so the newest generation is kept;
        /// otherwise the incoming tap drops (counted). Only captures with
        /// an EVENTS consumer tap at all; the rest disable intake.
        exit_taps: VecDeque<crate::history::ExitTap>,
        /// Full-queue tap drops for pids with no queued tap, never silent.
        /// Same-pid replacements are not drops (the newer exit matches
        /// every generation the older one matched) and are not counted.
        exit_tap_overflow: u64,
        /// Exit-tap intake switch. Commands whose capture drains EVENTS and
        /// transfers taps (profile with an EVENTS policy, trace) leave it
        /// on; commands that never transfer (metrics policies) disable it,
        /// so their exits cost one branch instead of filling the bounded
        /// queue and then paying a scan per exit. Default on: forgetting to
        /// disable only fills a counted queue, while forgetting to enable
        /// would leak rows silently.
        exit_taps_enabled: bool,
    }
}

impl ExitTapState {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            exit_taps: VecDeque::new(),
            exit_tap_overflow: 0,
            exit_taps_enabled: true,
        }
    }
}

impl Engine {
    /// Disables exit-tap intake for captures that never transfer taps
    /// (metrics policies): without a consumer the queue would only fill
    /// to its bound and then cost a scan per exit. Idempotent.
    pub(crate) fn disable_exit_taps(&mut self) {
        self.taps.exit_taps_enabled = false;
        // No tally either: exit-rescan records cannot be judged, so the
        // v0.7.2 mem-`gone` rule stands (see `scan_and_pin_with_proof`).
        self.budget.exit_rescans_mut().switch_off();
    }

    /// Taps one `LEADER_EXIT`/`_MAPPINGS` record for the process-exit
    /// retire path: the tracker frees the exiting process's semantic
    /// rows once the EVENTS drain reads past the tap-time producer
    /// position. A no-op when intake is disabled (no consumer). Past
    /// [`crate::history::EXIT_TAP_QUEUE_LIMIT`] an incoming tap for an
    /// already-queued pid evicts that pid's oldest tap and is kept —
    /// the later hook matches both generations, so nothing is lost and
    /// nothing is counted; otherwise the incoming tap drops and
    /// `exit_tap_overflow` counts it — the process keeps its rows,
    /// never silently.
    pub(crate) fn note_exit_tap(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.taps.exit_taps_enabled {
            return;
        }
        if self.taps.exit_taps.len() >= crate::history::EXIT_TAP_QUEUE_LIMIT {
            // Keep the newest generation for a reused pid: the later hook
            // matches every generation the evicted older hook matched, so
            // nothing leaks for that pid. New pids still drop incoming.
            if let Some(index) = self.taps.exit_taps.iter().position(|tap| tap.pid == pid) {
                self.taps.exit_taps.remove(index);
            } else {
                self.taps.exit_tap_overflow = self.taps.exit_tap_overflow.saturating_add(1);
                return;
            }
        }
        self.taps
            .exit_taps
            .push_back(crate::history::ExitTap { pid, hook_ts_ns });
    }

    /// Takes up to `max` tapped exits, oldest first, for transfer to
    /// the process tracker. The caller passes the tracker's free
    /// space, so the tracker queue never overflows.
    pub(crate) fn take_exit_taps(&mut self, max: usize) -> Vec<crate::history::ExitTap> {
        let take = max.min(self.taps.exit_taps.len());
        self.taps.exit_taps.drain(..take).collect()
    }

    /// `(queued taps, overflow drops)` for the A0 sampler.
    pub(crate) fn exit_tap_stats(&self) -> (usize, u64) {
        (self.taps.exit_taps.len(), self.taps.exit_tap_overflow)
    }

    /// `(queued taps, overflow drops)` for tests.
    #[cfg(test)]
    pub(crate) fn exit_taps_for_test(&self) -> (usize, u64) {
        self.exit_tap_stats()
    }
}
