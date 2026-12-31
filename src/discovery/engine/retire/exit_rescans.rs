//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/retire.rs

use super::*;

impl Engine {
    /// Feeds the tracker's exit call tallies to the held exit-rescan
    /// records and settles each new record's coverage against what is
    /// attached now (a provider file with an attached table or slot).
    /// Called by the run loop after each exit-tap transfer and at the
    /// terminal reap.
    pub(crate) fn settle_exit_rescans(&mut self, tallies: Vec<crate::history::ExitCallTally>) {
        // Loader records still parked count as witnesses too: their loads
        // happened whether or not dispatch reached them yet.
        let parked: Vec<(u32, u64)> = self
            .intake
            .pending()
            .iter()
            .filter(|queued| loader_record_may_map(&queued.record))
            .map(|queued| {
                (
                    (queued.record.pid_tgid >> 32) as u32,
                    queued.record.hook_ts_ns,
                )
            })
            .collect();
        let witnesses_complete = self.publish.counters().ring_loss == 0;
        let (plan, pinned) = (self.publish.plan(), self.publish.pinned());
        let ledger = self.budget.exit_rescans_mut();
        for (pid, hook_ts_ns) in parked {
            ledger.note_loader_witness(pid, hook_ts_ns);
        }
        ledger.note_tallies(tallies);
        ledger.settle_coverage(
            |key| plan_covers_file(plan, pinned, key),
            witnesses_complete,
        );
    }

    /// A process held for its failed memory re-scan is decided when its
    /// view retires as an expected removal: exited (proven now) or left
    /// the scope alive (the latch stays).
    pub(in crate::discovery::engine) fn settle_exit_rescan_at_removal(
        &mut self,
        owner: &ProcessView,
    ) {
        let proven = matches!(owner.life_within(self.frame.deadline()), Life::Ended(_));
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
        let table = &self.view_table;
        let mut series = process::leader_exit::FinalExitSeries::new();
        self.budget.exit_rescans_mut().settle_unretired(|record| {
            // The record's own view only: an unreleased id of the same
            // pid and start time (a released id may name another process).
            let held = table.view(record.view).filter(|view| {
                !record.view_released
                    && view.pid() == record.pid
                    && view.start_time() == record.start_time
            });
            match held {
                Some(view) => series.prove(|left| {
                    let until_ns = crate::attach::monotonic_ns()
                        .map(|now| now.saturating_add(left.as_nanos() as u64));
                    matches!(view.life_within(until_ns), Life::Ended(_))
                }),
                None => record.start_time.is_some_and(|start_time| {
                    matches!(
                        process::life_by_start(record.pid, start_time),
                        Life::Ended(_)
                    )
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
}
