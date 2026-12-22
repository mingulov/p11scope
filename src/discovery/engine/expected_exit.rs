//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct ExpectedExitState {
        expected_target_exit_pending: Option<ProcessViewId>,
        expected_target_exit: bool,
        /// When the expected-target-exit wait armed (wall clock): bounds the
        /// `profile --pid` wait for draining retirement cleanup, so a cleanup
        /// that stays queued ends the capture with a named PARTIAL reason
        /// instead of holding it open until Ctrl-C. `None` until armed;
        /// restarted whenever the drain makes progress, so only a stall with
        /// no progress at all trips the bound.
        expected_target_exit_since: Option<std::time::Instant>,
        /// Per-field low-water marks the wait above compares against:
        /// snapshotted at the arm, set to the current snapshot on every clock
        /// reset, left alone on stalls, cleared whenever the wait disarms. A
        /// wait whose pending was set directly snapshots its marks on its
        /// first observation instead.
        expected_target_exit_blocked: Option<ExpectedTargetExitBlocked>,
        /// Whether the expected-target-exit wait ended by tripping the
        /// no-progress bound (a stall) rather than by draining clear. Set once
        /// on the trip; the capture keeps it so the stop can name the stall on
        /// stderr beside the target-exit marker. Never set on the ordinary
        /// all-clear path.
        expected_target_exit_tripped: bool,
    }
}

impl ExpectedExitState {
    /// The named target's exit is proven and its cleanup still drains.
    pub(in crate::discovery::engine) fn waiting(&self) -> bool {
        self.expected_target_exit_pending.is_some()
    }

    /// The wait is for `view`.
    pub(in crate::discovery::engine) fn waits_for(&self, view: ProcessViewId) -> bool {
        self.expected_target_exit_pending == Some(view)
    }

    /// The target's exit is latched or its cleanup still drains.
    pub(in crate::discovery::engine) fn latched_or_waiting(&self) -> bool {
        self.expected_target_exit || self.waiting()
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            expected_target_exit_pending: None,
            expected_target_exit: false,
            expected_target_exit_since: None,
            expected_target_exit_blocked: None,
            expected_target_exit_tripped: false,
        }
    }
}

/// Wall-time bound on the expected-target-exit wait: after the named
/// target's exit is proven and the latch arms
/// (`arm_expected_target_exit`), the capture ends when pending retirement
/// cleanup drains — but a cleanup that stays queued (a conservative
/// candidate that never applies, loader ids that never drain) must not
/// hold a `profile --pid` capture open until Ctrl-C. When the armed wait
/// makes no drain progress for this long, the latch trips with a named
/// PARTIAL reason and keeps the calls collected so far. Mirrors
/// `JOINT_FINISH_NO_PROGRESS_TIMEOUT`: the same 6 s value, kept equal so
/// every terminal no-progress wait in the stop path ends on the one
/// established wedge horizon instead of inventing a second magic number.
/// Engine-local because the joint constant lives behind private inventory
/// modules this file cannot name.
pub(in crate::discovery::engine) const EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT:
    std::time::Duration = std::time::Duration::from_secs(6);

/// Blocking-set fingerprint behind the expected-target-exit no-progress
/// clock: one entry per all-clear conjunct in
/// `finalize_expected_target_exit`. The stored snapshot is a per-field
/// low-water mark kept since the last clock reset: any entry dropping
/// below its mark is drain progress and restarts the clock with the marks
/// set to the current snapshot. An out-and-back cycle that never drops
/// below its marks is a stall and trips. The three progress signals are:
/// a retirement settled (`views`, `retirement_intents` or
/// `pending_retirements` shrank, or `ended_pid_retirement` cleared); a
/// loader id cleared (`loader_registry.ids_for_view` shrank); a parked
/// record finalized (`pending_rejected_keys` or
/// `pending_discovery_records` shrank, or
/// `terminal_journal`/`terminal_batch` cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) struct ExpectedTargetExitBlocked {
    pub(in crate::discovery::engine) views: usize,
    pub(in crate::discovery::engine) intents: usize,
    pub(in crate::discovery::engine) retirements: usize,
    pub(in crate::discovery::engine) ended: bool,
    pub(in crate::discovery::engine) rejected: usize,
    pub(in crate::discovery::engine) loader_ids: usize,
    pub(in crate::discovery::engine) journal: bool,
    pub(in crate::discovery::engine) batch: bool,
    pub(in crate::discovery::engine) records: usize,
}

impl ExpectedTargetExitBlocked {
    /// The empty blocking set: every all-clear conjunct clear. The
    /// all-clear compares the snapshot against this, so the two lists
    /// cannot drift apart.
    pub(in crate::discovery::engine) const CLEAR: Self = Self {
        views: 0,
        intents: 0,
        retirements: 0,
        ended: false,
        rejected: 0,
        loader_ids: 0,
        journal: false,
        batch: false,
        records: 0,
    };

    /// True when any blocking entry dropped below its low-water mark in
    /// `previous`: the drain moved, even if another entry grew (newly
    /// queued work never erases observed progress).
    pub(in crate::discovery::engine) fn drained_since(&self, previous: &Self) -> bool {
        self.views < previous.views
            || self.intents < previous.intents
            || self.retirements < previous.retirements
            || (previous.ended && !self.ended)
            || self.rejected < previous.rejected
            || self.loader_ids < previous.loader_ids
            || (previous.journal && !self.journal)
            || (previous.batch && !self.batch)
            || self.records < previous.records
    }
}

impl Engine {
    /// The owner deliberately reaped the named PID-scope target during
    /// settlement (SIGKILL after signal-forwarding grace): its absence
    /// from later terminal passes is expected, not a lost generation.
    /// Observation-driven arming cannot cover this ordering — the exit
    /// record is still fresh when the terminal pass runs — so settlement
    /// marks it directly. PID scope only; other scopes never name one
    /// generation.
    pub(crate) fn note_owned_target_reaped(&mut self) {
        if matches!(self.inputs.scope, Scope::Pid(_)) {
            self.expected_exit.expected_target_exit = true;
        }
    }

    /// True once a named target's expected exit has been fully finalized:
    /// its view, links, and pending work are all released. Never true for a
    /// cgroup capture, which continues when one member exits.
    pub fn expected_target_exit(&self) -> bool {
        self.expected_exit.expected_target_exit
    }

    /// Module-only `--pid` target-exit detection: with every discovery
    /// record dropped, retirement-driven exit arming can never fire, so
    /// the capture-end check polls the retained named view's pin
    /// directly. Generation-safe (the view's pidfd names one
    /// generation); false in every other mode and scope.
    pub(crate) fn named_target_exited(&self) -> bool {
        if !self.module_only_active() {
            return false;
        }
        let Scope::Pid(pid) = &self.inputs.scope else {
            return false;
        };
        self.view_table
            .views
            .iter()
            .any(|view| view.pid() == *pid && view.original_exited() == Ok(true))
    }

    /// True once the expected-target-exit wait tripped its no-progress
    /// bound: the target exited but its cleanup never drained. False on
    /// the ordinary all-clear path and when the wait never armed.
    pub fn expected_target_exit_tripped(&self) -> bool {
        self.expected_exit.expected_target_exit_tripped
    }

    /// Only a *named* target's expected removal can end a capture: a cgroup
    /// capture continues when one member exits and stops only by its normal
    /// capture policy. One place decides that, so the two scopes cannot drift.
    pub(in crate::discovery::engine) fn arm_expected_target_exit(&mut self, view: ProcessViewId) {
        if matches!(self.inputs.scope, Scope::Pid(_)) {
            let blocked = self.snapshot_expected_target_exit_blocked(view);
            self.expected_exit.expected_target_exit_pending = Some(view);
            self.expected_exit.expected_target_exit_since = Some(std::time::Instant::now());
            self.expected_exit.expected_target_exit_blocked = Some(blocked);
        }
    }

    /// Snapshots the blocking set behind the expected-target-exit wait:
    /// the same conjuncts `finalize_expected_target_exit` needs empty
    /// for its all-clear.
    pub(in crate::discovery::engine) fn snapshot_expected_target_exit_blocked(
        &self,
        view: ProcessViewId,
    ) -> ExpectedTargetExitBlocked {
        ExpectedTargetExitBlocked {
            views: self.view_table.views.len(),
            intents: self.retire.intents().len(),
            retirements: self.retire.queued().len(),
            ended: self.retire.ended().is_some(),
            rejected: self.retire.rejected_keys().len(),
            loader_ids: self.loader_registry.ids_for_view(view).len(),
            journal: self.terminal.draining(),
            batch: self.terminal.batch().is_some(),
            records: self.intake.pending_discovery_records.len(),
        }
    }

    pub(in crate::discovery::engine) fn finalize_expected_target_exit(&mut self) {
        let Some(view) = self.expected_exit.expected_target_exit_pending else {
            return;
        };
        let blocked = self.snapshot_expected_target_exit_blocked(view);
        if blocked == ExpectedTargetExitBlocked::CLEAR {
            self.expected_exit.expected_target_exit_pending = None;
            self.expected_exit.expected_target_exit_blocked = None;
            self.expected_exit.expected_target_exit = true;
            return;
        }
        if self.expected_exit.expected_target_exit {
            // Already latched — owned `run` settlement, or an all-clear
            // behind a re-armed pending: no wait is outstanding, so there
            // is nothing to bound and no PARTIAL mark to add. `run`
            // behaviour is unchanged.
            return;
        }
        // Drain progress restarts the no-progress clock: a retirement
        // settled, a loader id cleared, or a parked record finalized (see
        // `ExpectedTargetExitBlocked`). Progress drops below the low-water
        // marks and sets them to the current snapshot; a stall leaves the
        // marks alone, so an out-and-back cycle cannot keep resetting the
        // clock. Only a stall with no progress trips the bound below.
        let now = std::time::Instant::now();
        match self.expected_exit.expected_target_exit_blocked {
            Some(previous) if blocked.drained_since(&previous) => {
                self.expected_exit.expected_target_exit_since = Some(now);
                self.expected_exit.expected_target_exit_blocked = Some(blocked);
            }
            None => {
                self.expected_exit.expected_target_exit_blocked = Some(blocked);
            }
            Some(_) => {}
        }
        // The trip is suppressed after an operator stop and during the
        // collected finish: once the operator asked the capture to stop, or
        // the collected finish has started, no trip mark is added. A stop
        // at `--duration` expiry sets no cancel flag, so it can still
        // trip: the target really exited and the stall is real. The
        // all-clear latch above still runs everywhere.
        if self.cancellation_requested() || self.graph.finishing() {
            return;
        }
        // A retirement cleanup that stays queued must not hold a
        // `profile --pid` capture open past its target's exit forever:
        // when the armed wait makes no drain progress for the whole
        // no-progress bound, end the wait with a named PARTIAL reason and
        // keep the calls collected so far. The arm proves the target
        // exited, so the bound can only trip after the exit — never while
        // the target is alive.
        let since = *self
            .expected_exit
            .expected_target_exit_since
            .get_or_insert(now);
        let stalled = since.elapsed();
        if stalled >= EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT {
            self.mark_partial(
                "live discovery transaction",
                &format!(
                    "the named target exited but its cleanup was still pending after {}s; \
                     the capture ends with the calls collected so far",
                    stalled.as_secs()
                ),
            );
            self.expected_exit.expected_target_exit_pending = None;
            self.expected_exit.expected_target_exit_blocked = None;
            self.expected_exit.expected_target_exit = true;
            self.expected_exit.expected_target_exit_tripped = true;
        }
    }
}
