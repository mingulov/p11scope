//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/retire.rs

use super::*;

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
    /// True once a named target's expected exit has been fully finalized:
    /// its view, links, and pending work are all released. Never true for a
    /// cgroup capture, which continues when one member exits.
    pub fn expected_target_exit(&self) -> bool {
        self.expected_target_exit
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
        let Scope::Pid(pid) = &self.scope else {
            return false;
        };
        self.views
            .iter()
            .any(|view| view.pid() == *pid && view.original_exited() == Ok(true))
    }

    /// True once the expected-target-exit wait tripped its no-progress
    /// bound: the target exited but its cleanup never drained. False on
    /// the ordinary all-clear path and when the wait never armed.
    pub fn expected_target_exit_tripped(&self) -> bool {
        self.expected_target_exit_tripped
    }

    /// Feeds the tracker's exit call tallies to the held exit-rescan
    /// records and settles each new record's coverage against what is
    /// attached now (a provider file with an attached table or slot).
    /// Called by the run loop after each exit-tap transfer and at the
    /// terminal reap.
    pub(crate) fn settle_exit_rescans(&mut self, tallies: Vec<crate::history::ExitCallTally>) {
        // Loader records still parked count as witnesses too: their loads
        // happened whether or not dispatch reached them yet.
        let parked: Vec<(u32, u64)> = self
            .pending_discovery_records
            .iter()
            .filter(|queued| loader_record_may_map(&queued.record))
            .map(|queued| {
                (
                    (queued.record.pid_tgid >> 32) as u32,
                    queued.record.hook_ts_ns,
                )
            })
            .collect();
        let witnesses_complete = self.counter_snapshot.ring_loss == 0;
        let plan = &self.plan;
        let ledger = self.budget.exit_rescans_mut();
        for (pid, hook_ts_ns) in parked {
            ledger.note_loader_witness(pid, hook_ts_ns);
        }
        ledger.note_tallies(tallies);
        ledger.settle_coverage(|key| plan_covers_file(plan, key), witnesses_complete);
    }

    /// A process held for its failed memory re-scan is decided when its
    /// view retires as an expected removal: exited (proven now) or left
    /// the scope alive (the latch stays).
    pub(in crate::discovery::engine) fn settle_exit_rescan_at_removal(
        &mut self,
        owner: &ProcessView,
    ) {
        let proven = process::whole_group_proven_exited(owner);
        self.budget.exit_rescans_mut().settle_retired(
            owner.id(),
            owner.pid(),
            owner.start_time(),
            proven,
        );
    }

    /// Capture end: one bounded final exit proof for every record still
    /// pending (its view never retired as an expected removal), then the
    /// final settle. A view still held proves through its pin; a view
    /// already gone proves only by its pid naming no live process of the
    /// retained start time. Unproven, the latch stays.
    pub(crate) fn finalize_exit_rescans(&mut self, tallies: Vec<crate::history::ExitCallTally>) {
        let views = &self.views;
        self.budget.exit_rescans_mut().settle_unretired(|record| {
            // The record's own view only: an unreleased id of the same
            // pid and start time (a released id may name another process).
            match views.iter().find(|view| {
                !record.view_released
                    && view.id() == record.view
                    && view.pid() == record.pid
                    && view.start_time() == record.start_time
            }) {
                Some(view) => process::whole_group_proven_exited(view),
                None => record.start_time.is_some_and(|start_time| {
                    process::pid_generation_ended(record.pid, start_time)
                }),
            }
        });
        self.settle_exit_rescans(tallies);
    }

    /// The EVENTS ring lost records: every exit-rescan count reads
    /// unknown (a lost CALL reached no tally).
    pub(crate) fn forget_exit_rescan_counts(&mut self) {
        self.budget.exit_rescans_mut().forget_counts();
    }

    /// The owed exit-rescan records, as internal skips (pid order).
    pub(crate) fn exit_rescan_skips(&self) -> Vec<Skipped> {
        self.budget.exit_rescans().owed()
    }

    /// The public exit-rescan counts: proven-exited processes owed a
    /// record, and their captured calls (`None` when any count is unknown).
    pub(crate) fn exit_rescan_evidence(&self) -> render::ExitRescanEvidence {
        use crate::discovery::exit_rescan::{ExitCalls, ExitProof};
        let mut evidence = render::ExitRescanEvidence::default();
        let mut owed: Vec<_> = self
            .budget
            .exit_rescans()
            .records()
            .iter()
            .filter(|record| !record.silent() && record.proof == ExitProof::Proven)
            .collect();
        owed.sort_by_key(|record| (record.pid, record.admitted_ns));
        for record in owed {
            let calls = match record.calls {
                ExitCalls::Known(calls) => Some(calls),
                ExitCalls::Awaiting | ExitCalls::Unknown => None,
            };
            evidence.processes = evidence.processes.saturating_add(1);
            evidence.calls = evidence
                .calls
                .zip(calls)
                .map(|(sum, calls)| sum.saturating_add(calls));
            if evidence.list.len() < render::EXIT_RESCAN_LIST_LIMIT {
                // The path the view sampled while the group was live;
                // an exiting process is never re-read for one, so an
                // absent sample stays unknown, typed.
                let (executable, executable_unknown) = match &record.executable {
                    Some(Some(path)) => (Some(path.clone()), None),
                    Some(None) => (None, Some(render::EXIT_RESCAN_EXECUTABLE_UNREADABLE)),
                    None => (None, Some(render::EXIT_RESCAN_EXECUTABLE_NOT_RETAINED)),
                };
                evidence.list.push(render::ExitRescanEntry {
                    pid: record.pid,
                    start_time: record.start_time,
                    executable,
                    executable_unknown,
                    calls,
                    unscanned_mapping: record.covered != Some(true),
                });
            } else {
                evidence.list_dropped = evidence.list_dropped.saturating_add(1);
            }
        }
        evidence
    }

    /// Only a *named* target's expected removal can end a capture: a cgroup
    /// capture continues when one member exits and stops only by its normal
    /// capture policy. One place decides that, so the two scopes cannot drift.
    pub(in crate::discovery::engine) fn arm_expected_target_exit(&mut self, view: ProcessViewId) {
        if matches!(self.scope, Scope::Pid(_)) {
            let blocked = self.snapshot_expected_target_exit_blocked(view);
            self.expected_target_exit_pending = Some(view);
            self.expected_target_exit_since = Some(std::time::Instant::now());
            self.expected_target_exit_blocked = Some(blocked);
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
            views: self.views.len(),
            intents: self.retirement_intents.len(),
            retirements: self.pending_retirements.len(),
            ended: self.ended_pid_retirement.is_some(),
            rejected: self.pending_rejected_keys.len(),
            loader_ids: self.loader_registry.ids_for_view(view).len(),
            journal: self.terminal_journal.is_some(),
            batch: self.terminal_batch.is_some(),
            records: self.pending_discovery_records.len(),
        }
    }

    pub(in crate::discovery::engine) fn finalize_expected_target_exit(&mut self) {
        let Some(view) = self.expected_target_exit_pending else {
            return;
        };
        let blocked = self.snapshot_expected_target_exit_blocked(view);
        if blocked == ExpectedTargetExitBlocked::CLEAR {
            self.expected_target_exit_pending = None;
            self.expected_target_exit_blocked = None;
            self.expected_target_exit = true;
            return;
        }
        if self.expected_target_exit {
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
        match self.expected_target_exit_blocked {
            Some(previous) if blocked.drained_since(&previous) => {
                self.expected_target_exit_since = Some(now);
                self.expected_target_exit_blocked = Some(blocked);
            }
            None => {
                self.expected_target_exit_blocked = Some(blocked);
            }
            Some(_) => {}
        }
        // The trip is suppressed after an operator stop and during the
        // collected finish: once the operator asked the capture to stop, or
        // the collected finish has started, no trip mark is added. A stop
        // at `--duration` expiry sets no cancel flag, so it can still
        // trip: the target really exited and the stall is real. The
        // all-clear latch above still runs everywhere.
        if self.cancellation_requested() || self.collected_finish_actions.is_some() {
            return;
        }
        // A retirement cleanup that stays queued must not hold a
        // `profile --pid` capture open past its target's exit forever:
        // when the armed wait makes no drain progress for the whole
        // no-progress bound, end the wait with a named PARTIAL reason and
        // keep the calls collected so far. The arm proves the target
        // exited, so the bound can only trip after the exit — never while
        // the target is alive.
        let since = *self.expected_target_exit_since.get_or_insert(now);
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
            self.expected_target_exit_pending = None;
            self.expected_target_exit_blocked = None;
            self.expected_target_exit = true;
            self.expected_target_exit_tripped = true;
        }
    }
}
