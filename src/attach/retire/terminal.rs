//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs

use super::*;

/// Move-only terminal work, stored inside its original Session. Submission is
/// not settlement; only the joined worker receipt can reach Complete.
#[derive(Default)]
pub(in crate::attach) enum OwnedProducerDetach {
    #[default]
    NotStarted,
    Pending {
        worker: CleanupWorker,
        started: std::time::Instant,
        had_work: bool,
        progress: cleanup_worker::DetachPollPrinter,
    },
    Unproved,
    Complete,
}

/// Non-consuming reap progress: `Pending` keeps the SAME worker thread
/// and every original lease in place; only a joined receipt reaches
/// `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerDetachProgress {
    Pending,
    Complete,
}

impl OwnedProducerDetach {
    pub(in crate::attach) fn started(&self) -> bool {
        !matches!(self, Self::NotStarted)
    }

    /// Snapshot-only readiness. Attempted is not settled: only returned
    /// closes count, and this never moves a worker. Production reaps
    /// through `poll`; only tests still snapshot readiness.
    #[cfg(test)]
    pub(in crate::attach) fn ready_to_finish(&self) -> bool {
        match self {
            Self::Pending { worker, .. } => {
                let progress = worker.progress();
                !worker.running()
                    || progress
                        .released
                        .checked_add(progress.uncertain)
                        .is_some_and(|settled| settled >= progress.total)
            }
            Self::Complete => true,
            Self::NotStarted | Self::Unproved => false,
        }
    }

    pub(in crate::attach) fn drive(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let prior = std::mem::replace(self, Self::Unproved);
        let Self::Pending {
            worker,
            started,
            had_work,
            ..
        } = prior
        else {
            if matches!(prior, Self::Complete) {
                *self = Self::Complete;
                return finish_producer_detach(detached, failures, Ok(()));
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven");
        };
        // Empty workers still join honestly, without adding an empty-cleanup
        // notice to captures which owned no native producers.
        let mut quiet = std::io::sink();
        let output: &mut dyn std::io::Write = if had_work { out } else { &mut quiet };
        let exit = cleanup_worker::drive_cleanup_with_progress(
            worker,
            second_signal,
            output,
            std::time::Duration::from_secs(1),
            crate::run::capture_diagnostics_on(),
        );
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete =
            matches!(&exit, cleanup_worker::CleanupExit::Completed(receipt) if receipt.completed);
        let result = match cleanup_worker::settle_cleanup_exit(exit) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        }
        result
    }

    /// Non-consuming reap: while the worker thread is still closing,
    /// `try_join` reports pending and the SAME worker stays in place
    /// with every original lease. Only a joined receipt settles, through
    /// the same `settle_cleanup_exit` + `finish_producer_detach` path as
    /// `drive`. Pending polls print the one-shot estimate and the ~1/s
    /// progress line through `out`, same text as the blocking `drive`,
    /// unless the diagnostics switch gates them.
    pub(in crate::attach) fn poll(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        self.poll_with_progress(
            failures,
            detached,
            wall_ms,
            out,
            crate::run::capture_diagnostics_on(),
        )
    }

    /// [`poll`](Self::poll) with an explicit progress switch, so tests
    /// pin the verbose and the default path without touching the
    /// process-global verbosity. Production reads the switch from the
    /// diagnostics gate.
    pub(in crate::attach) fn poll_with_progress(
        &mut self,
        failures: &mut Vec<String>,
        detached: &mut bool,
        wall_ms: &mut u64,
        out: &mut dyn std::io::Write,
        show_progress: bool,
    ) -> Result<ProducerDetachProgress> {
        let Self::Pending {
            worker,
            started,
            had_work,
            progress,
        } = self
        else {
            if matches!(self, Self::Complete) {
                finish_producer_detach(detached, failures, Ok(()))?;
                return Ok(ProducerDetachProgress::Complete);
            }
            if matches!(self, Self::NotStarted) {
                bail!("owned producer detach not begun");
            }
            *detached = false;
            bail!("producer detach has no unsettled owned job; completion remains unproven")
        };
        let started = *started;
        let had_work = *had_work;
        let Some(receipt) = worker.try_join() else {
            progress.poll_pending(worker, had_work, out, show_progress);
            return Ok(ProducerDetachProgress::Pending);
        };
        *wall_ms = record_detach_wall_ms(*wall_ms, had_work, detach_wall_ms_since(started));
        let complete = receipt.completed;
        let result = match cleanup_worker::settle_cleanup_exit(
            cleanup_worker::CleanupExit::Completed(receipt),
        ) {
            Ok(joined_failures) => {
                failures.extend(joined_failures);
                if !complete && failures.is_empty() {
                    failures
                        .push("joined producer cleanup did not prove complete settlement".into());
                }
                Ok(())
            }
            Err(interrupted) => Err(interrupted.into()),
        };
        let result = finish_producer_detach(detached, failures, result);
        if result.is_ok() {
            *self = Self::Complete;
        } else {
            *self = Self::Unproved;
        }
        result?;
        Ok(ProducerDetachProgress::Complete)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::attach) enum TerminalProducerFamily {
    Registered,
    InstanceHooks,
}

/// The terminal submission boundary over the Session's original owner
/// registries. Tests replace native take I/O while using its actual worker.
pub(in crate::attach) fn submit_terminal_ownership(
    worker: &CleanupWorker,
    leases: cleanup_worker::FileLeases,
    mut take: impl FnMut(TerminalProducerFamily) -> Vec<Result<(OwnedLink, ProducerProgram)>>,
) -> Vec<String> {
    let mut owned = Vec::new();
    let mut failures = Vec::new();
    for family in [
        TerminalProducerFamily::Registered,
        TerminalProducerFamily::InstanceHooks,
    ] {
        for outcome in take(family) {
            match outcome {
                Ok(link) => owned.push(link),
                Err(error) => failures.push(format!("{error:#}")),
            }
        }
    }
    worker.note_transfer_failed(failures.len());
    worker.submit(owned, leases, DetachOrder);
    failures
}

/// The completion mint's bounded terminal EVENTS poll over the retained
/// consumer: counts consumed records and the malformed delta, and reports
/// `backlog` when the poll stopped with records queued, plus a separate
/// `head_pending` when positions still show unread bytes after an empty
/// read (the head is reserved but uncommitted — the unbounded `poll` maps
/// that Pending head to `None`, so positions are the verdict, per
/// `events_head_pending`). Generic over the source so tests pin the exact
/// verdict the mint consumes.
pub(in crate::attach) struct TerminalPollVerdict {
    pub(in crate::attach) backlog: bool,
    pub(in crate::attach) head_pending: bool,
    pub(in crate::attach) terminal_events: u64,
    pub(in crate::attach) terminal_malformed: u64,
}

pub(in crate::attach) fn terminal_poll_verdict<S>(
    drain: &mut events::EventDrain<S>,
) -> TerminalPollVerdict
where
    S: events::RecordSource + events::BoundedRecordSource,
{
    let malformed_before = drain.malformed();
    let mut terminal_events = 0u64;
    let backlog = drain.poll(Some(events::TERMINAL_DRAIN_BOUND), |_| {
        terminal_events = terminal_events.saturating_add(1);
        std::ops::ControlFlow::Continue(())
    });
    TerminalPollVerdict {
        backlog,
        head_pending: events::events_head_pending(drain),
        terminal_events,
        terminal_malformed: drain.malformed().saturating_sub(malformed_before),
    }
}

pub(in crate::attach) fn validate_counter_group_retirement(
    links: &[RegisteredLink],
    requested: &BTreeSet<u32>,
) -> Result<()> {
    if let Some(slot) = find_partial_multi_member(links, requested) {
        bail!(
            "private Counts slot {slot} requires whole-group retirement; published groups cannot rebuild"
        );
    }
    Ok(())
}

pub(in crate::attach) fn finish_producer_detach(
    detached: &mut bool,
    failures: &[String],
    result: Result<()>,
) -> Result<()> {
    *detached = result.is_ok() && failures.is_empty();
    result?;
    if !failures.is_empty() {
        bail!(
            "producer detach ownership remains uncertain: {}",
            failures.join("; ")
        );
    }
    Ok(())
}
