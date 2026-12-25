//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! The pause I/O seam.

use super::*;
use crate::attach::HooksQuiet;

/// The coordinator owns policy, not Aya. This fixed-purpose seam is also the
/// complete failure-injection surface: one clock, task reader, task-start
/// reader, hook-attach clock, discovery owner, authorization map, Engine batch
/// application, marker, pidfd resume, and terminal detach action.
pub(crate) trait PauseIo {
    fn now_ns(&mut self) -> Result<u64, String>;
    fn wait_one_ms(&mut self) -> Result<(), String>;
    fn task_states(&mut self, pid: u32) -> Result<BTreeMap<u32, u8>, String>;
    /// Every task of `pid` with its state letter and kernel start time in
    /// boot-relative clock ticks (`/proc/<pid>/task/<tid>/stat` fields 3 and
    /// 22), both from one read of each `stat` file. A `None` start is undated
    /// and never treated as covered.
    fn task_samples(&mut self, pid: u32) -> Result<BTreeMap<u32, TaskSample>, String>;
    /// When the last provider hook attach completed, in `CLOCK_BOOTTIME`
    /// nanoseconds (the start-time-tick domain). `None` when no attach has
    /// completed or one is still in flight: then no thread born after
    /// preflight dates as covered.
    fn last_hook_attach_boot_ns(&mut self) -> Option<u64>;
    /// The `CLOCK_BOOTTIME` reading, in nanoseconds (the hook-attach clock's
    /// domain); `None` when it cannot be read.
    fn boot_now_ns(&mut self) -> Option<u64>;
    fn dequeue(&mut self) -> Result<Option<DiscoveryItem>, String>;
    /// Writes the authorization. An error means nothing was written.
    fn arm(
        &mut self,
        cell: &mut HeldCell,
        authority: &PauseAuthority,
    ) -> Result<ArmOutcome, String>;
    fn authorization(&mut self, cell: &HeldCell) -> Result<Authorization, String>;
    /// Deletes the authorization; exact only with the `quiet` proof.
    fn disarm(
        &mut self,
        cell: &mut HeldCell,
        authority: &PauseAuthority,
        quiet: Option<HooksQuiet>,
    ) -> Result<Disarmed, String>;
    /// The proof that no hook can win the authorization any more, once the
    /// capture has stopped its hooks.
    fn hooks_quiet(&mut self) -> Option<HooksQuiet>;
    /// Waits until every hook running now has finished. False when that
    /// cannot be proven.
    fn wait_hooks_out(&mut self, cell: &mut HeldCell) -> bool;
    /// Whether a stop signal sent to the process is pending or has stopped
    /// one of its tasks.
    fn stop_landed(&mut self, pid: u32) -> Result<bool, String>;
    fn apply_batch(
        &mut self,
        records: Vec<DiscoveryRecord>,
        deadline: Option<u64>,
        additions_allowed: bool,
        pause_owned: bool,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<PauseBatchOutcome, PauseBatchError>;
    fn account_unvalidated_records(&mut self, count: u64);
    fn reconcile_terminal_authority(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String>;
    fn cleanup_terminal_batch_without_replay(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String>;
    /// Gives a terminal batch the coordinator still holds back to the engine.
    fn hand_back_terminal_batch(
        &mut self,
        terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), String>;
    fn terminal_authority_pending(&self) -> bool {
        false
    }
    /// Scans once more what got its loader hook back while it ran. Asked only
    /// while the child runs and no stop is due.
    fn look_after_arms(
        &mut self,
        _terminal_batch: &mut Option<TerminalBatch>,
    ) -> Result<(), PauseBatchError> {
        Ok(())
    }
    fn revalidate_after_release(
        &mut self,
        pause_owned: bool,
    ) -> Result<PauseRevalidationOutcome, String>;
    fn marker_seen(&mut self) -> Result<bool, String>;
    fn resume(&mut self, authority: &PauseAuthority) -> Result<(), String>;
    fn detach_pause_links(&mut self) -> Result<(), String>;

    fn same_generation(&mut self, _pid: u32, _generation: u64) -> Result<bool, String> {
        Ok(true)
    }

    fn original_exited(&mut self) -> Result<bool, String> {
        Ok(false)
    }

    fn ring_loss(&mut self) -> Result<u64, String> {
        Ok(0)
    }

    fn cancelled(&mut self) -> Result<bool, String> {
        Ok(false)
    }

    fn take_stop_candidate_seen(&mut self) -> bool {
        false
    }

    /// Whether the owned child still has a provider whose function table is
    /// not published: its probes are not all attached yet.
    fn publication_pending(&mut self) -> bool {
        false
    }

    /// How many provider files and function tables of the owned child are
    /// known now.
    fn providers_known(&mut self) -> usize {
        0
    }

    /// The owned pause chain ended while `publication_pending` held.
    fn note_unpaused_publication(&mut self) {}

    /// A cycle did not confirm: its stop protects nothing.
    fn note_unconfirmed_cycle(&mut self) {}

    /// The authorization went away without proof that no hook had used it.
    fn note_stop_doubt(&mut self, _why: StopDoubt) {}

    /// The pause arm failed before the first epoch and the run
    /// continues without pause protection: file the named gap.
    fn note_arm_failed(&mut self) {}

    /// A release after a failed pause arm could not be proven while the
    /// owned child lived (or its liveness was unreadable): file the
    /// named gap. Repeat filings dedupe downstream to the one row.
    fn note_release_unproven(&mut self) {}
}
