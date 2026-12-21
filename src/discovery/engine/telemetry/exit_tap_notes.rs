//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    /// Disables exit-tap intake for captures that never transfer taps
    /// (metrics policies): without a consumer the queue would only fill
    /// to its bound and then cost a scan per exit. Idempotent.
    pub(crate) fn disable_exit_taps(&mut self) {
        self.exit_taps_enabled = false;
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
        if !self.exit_taps_enabled {
            return;
        }
        if self.exit_taps.len() >= crate::history::EXIT_TAP_QUEUE_LIMIT {
            // Keep the newest generation for a reused pid: the later hook
            // matches every generation the evicted older hook matched, so
            // nothing leaks for that pid. New pids still drop incoming.
            if let Some(index) = self.exit_taps.iter().position(|tap| tap.pid == pid) {
                self.exit_taps.remove(index);
            } else {
                self.exit_tap_overflow = self.exit_tap_overflow.saturating_add(1);
                return;
            }
        }
        self.exit_taps
            .push_back(crate::history::ExitTap { pid, hook_ts_ns });
    }

    /// Takes up to `max` tapped exits, oldest first, for transfer to
    /// the process tracker. The caller passes the tracker's free
    /// space, so the tracker queue never overflows.
    pub(crate) fn take_exit_taps(&mut self, max: usize) -> Vec<crate::history::ExitTap> {
        let take = max.min(self.exit_taps.len());
        self.exit_taps.drain(..take).collect()
    }

    /// `(queued taps, overflow drops)` for the A0 sampler.
    pub(crate) fn exit_tap_stats(&self) -> (usize, u64) {
        (self.exit_taps.len(), self.exit_tap_overflow)
    }

    /// `(queued taps, overflow drops)` for tests.
    #[cfg(test)]
    pub(crate) fn exit_taps_for_test(&self) -> (usize, u64) {
        self.exit_tap_stats()
    }

    /// Records that `record`'s thread group ran in a kernel hook at its
    /// stamp. Any kind counts except the group's own leader-exit hooks: a
    /// later stamp proves a member executed after the leader exited.
    pub(in crate::discovery::engine) fn note_group_record(&mut self, record: &DiscoveryRecord) {
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let stamp = if record.hook_ts_ns == 0 {
            u64::MAX
        } else {
            record.hook_ts_ns
        };
        let latest = self.group_last_record_ns.entry(pid).or_insert(stamp);
        *latest = (*latest).max(stamp);
    }
}
