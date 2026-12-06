//! Processes whose memory re-scan failed because they were exiting.
//!
//! A failed `/proc/<pid>/mem` open on a process in its final exit is the
//! ordinary end of that process, not a capture-wide loss of memory
//! visibility. It is still owed an account: its PKCS#11 calls are captured
//! by the per-file probes regardless of the scan, but a table only that
//! process exposed would never have been attached, and those calls would
//! be invisible. So the engine holds one record per such process instead
//! of latching `scan_unavailable`:
//!
//! * the decision waits for the exit proof — taken at the scan, or later
//!   when the engine retires the view as exited; a record never proven
//!   keeps the capture-wide latch;
//! * the record learns its captured call count `K` from the tracker once
//!   the EVENTS drain read past the process's leader exit (every pre-exit
//!   CALL reduced), matched by pid and the view's admission time;
//! * it falls silent only for a proven exit with `K == 0` whose every
//!   provider mapping already had an attached table — nothing in it was
//!   left unscanned. Anything unknown stays a record.
//!
//! The ledger rides the capture's one [`CaptureWorkBudget`]: every
//! production scan already threads that budget, so no scan can file into
//! a ledger the engine never reads.
//!
//! [`CaptureWorkBudget`]: crate::discovery::scan::CaptureWorkBudget

use std::collections::VecDeque;

use p11scope_manifest::maps::ObjectKey;

use crate::discovery::scan::Skipped;
use crate::history::ExitCallTally;
use crate::process::ProcessViewId;

/// Most records one capture holds. A record past it is refused and the
/// caller latches the capture-wide `gone` instead: never a silent drop.
pub(crate) const EXIT_RESCAN_LIMIT: usize = 4096;

/// Most exit call tallies kept for records filed after their tally
/// arrived (the tally of an exit the drain passed before the scan that
/// failed on it was filed). Oldest drop first.
pub(crate) const EXIT_TALLY_LIMIT: usize = crate::history::EXIT_TAP_QUEUE_LIMIT;

/// Whether the record's process is proven to have exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitProof {
    /// The whole group was proven exited at the scan or at view retirement.
    Proven,
    /// Not proven yet: decided when the engine retires the view.
    Pending,
    /// The view retired without an exit proof (it left the scope alive, or
    /// the proof read failed): the capture-wide latch stays.
    Unproven,
}

/// The process's captured PKCS#11 call count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitCalls {
    /// No tally for its leader exit has arrived yet.
    Awaiting,
    Known(u64),
    /// The tally could not be exact (a tie, an unadmitted call, a lost tally).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExitRescan {
    pub(crate) view: ProcessViewId,
    pub(crate) pid: u32,
    /// The view's monotonic admission time: the process was alive then, so
    /// its leader exit is the first tapped exit of `pid` at or after it.
    pub(crate) admitted_ns: u64,
    /// The `/proc` start time (clock ticks since boot) the view's pin
    /// retained at admission; `None` when it was unreadable then.
    pub(crate) start_time: Option<u64>,
    pub(crate) proof: ExitProof,
    pub(crate) calls: ExitCalls,
    /// The leader-exit hook time the call count was bound to.
    pub(crate) exit_hook_ns: Option<u64>,
    /// Provider files the failed scan listed from the process's maps, or
    /// `None` when that listing is not known to be complete.
    pub(crate) mapped: Option<Vec<ObjectKey>>,
    /// Whether every listed provider file had an attached table when the
    /// engine settled the record; `None` until settled.
    pub(crate) covered: Option<bool>,
}

impl ExitRescan {
    pub(crate) fn new(
        view: ProcessViewId,
        pid: u32,
        admitted_ns: u64,
        start_time: Option<u64>,
        proven: bool,
        mapped: Option<Vec<ObjectKey>>,
    ) -> Self {
        Self {
            view,
            pid,
            admitted_ns,
            start_time,
            proof: if proven {
                ExitProof::Proven
            } else {
                ExitProof::Pending
            },
            calls: ExitCalls::Awaiting,
            exit_hook_ns: None,
            mapped,
            covered: None,
        }
    }

    /// The one case that owes nothing: a proven exit with no captured call
    /// and no provider mapping left unscanned.
    pub(crate) fn silent(&self) -> bool {
        self.proof == ExitProof::Proven
            && self.calls == ExitCalls::Known(0)
            && self.covered == Some(true)
    }

    /// The record's internal reason. The subject names the process by pid;
    /// both stay internal unless the public projection names them.
    pub(crate) fn reason(&self) -> String {
        if self.proof != ExitProof::Proven {
            return EXIT_RESCAN_UNPROVEN_REASON.to_string();
        }
        let calls = match self.calls {
            ExitCalls::Known(calls) => format!("{calls} captured calls"),
            ExitCalls::Awaiting | ExitCalls::Unknown => "captured call count unknown".to_string(),
        };
        let unscanned = if self.covered == Some(true) {
            ""
        } else {
            "; a provider mapping it held was not scanned"
        };
        format!("{EXIT_RESCAN_REASON}; {calls}{unscanned}")
    }

    pub(crate) fn skipped(&self) -> Skipped {
        Skipped {
            subject: crate::discovery::scan::mem_open_subject(self.pid),
            reason: self.reason(),
        }
    }
}

/// Reason prefix of a proven-exit record.
pub(crate) const EXIT_RESCAN_REASON: &str = "memory re-scan failed while it exited";
/// Reason of a record whose exit was never proven.
pub(crate) const EXIT_RESCAN_UNPROVEN_REASON: &str =
    "memory re-scan failed and the process was not proven exited";

#[derive(Debug, Default)]
pub(crate) struct ExitRescanLedger {
    records: Vec<ExitRescan>,
    tallies: VecDeque<ExitCallTally>,
    overflow: bool,
}

impl ExitRescanLedger {
    /// Holds one record, merging a repeat for the same process (a later
    /// pass re-scanning the same view). `false` when the ledger is full:
    /// the caller keeps the capture-wide latch.
    pub(crate) fn hold(&mut self, mut record: ExitRescan) -> bool {
        if let Some(held) = self.records.iter_mut().find(|held| {
            held.view == record.view
                && held.pid == record.pid
                && held.admitted_ns == record.admitted_ns
        }) {
            if record.proof == ExitProof::Proven && held.proof == ExitProof::Pending {
                held.proof = ExitProof::Proven;
            }
            held.mapped = match (held.mapped.take(), record.mapped) {
                (Some(mut keys), Some(more)) => {
                    for key in more {
                        if !keys.contains(&key) {
                            keys.push(key);
                        }
                    }
                    Some(keys)
                }
                _ => None,
            };
            held.covered = None;
            return true;
        }
        if self.records.len() >= EXIT_RESCAN_LIMIT {
            self.overflow = true;
            return false;
        }
        bind_tally(&self.tallies, &mut record);
        self.records.push(record);
        true
    }

    /// Takes the tracker's exit call tallies: each binds to the awaiting
    /// record of its pid whose admission precedes the exit (the earliest
    /// such exit — the record's own process; a reused pid's successor
    /// exits later).
    pub(crate) fn note_tallies(&mut self, tallies: impl IntoIterator<Item = ExitCallTally>) {
        let fresh: Vec<ExitCallTally> = tallies.into_iter().collect();
        // Late calls on an exit already bound add to its count.
        for record in &mut self.records {
            if let Some(hook) = record.exit_hook_ns {
                for tally in fresh.iter().filter(|tally| {
                    tally.late && tally.pid == record.pid && tally.hook_ts_ns == hook
                }) {
                    record.calls = add_calls(record.calls, tally.calls);
                }
            }
        }
        for tally in fresh {
            if self.tallies.len() >= EXIT_TALLY_LIMIT {
                self.tallies.pop_front();
            }
            self.tallies.push_back(tally);
        }
        for record in &mut self.records {
            bind_tally(&self.tallies, record);
        }
    }

    /// The engine retired `view` (pid `pid`): a pending record of it is
    /// decided now, proven or not.
    pub(crate) fn settle_retired(&mut self, view: ProcessViewId, pid: u32, proven: bool) {
        for record in &mut self.records {
            if record.view == view && record.pid == pid && record.proof == ExitProof::Pending {
                record.proof = if proven {
                    ExitProof::Proven
                } else {
                    ExitProof::Unproven
                };
            }
        }
    }

    /// Settles each unsettled record's coverage against what is attached
    /// now: `covers` answers whether one provider file has an attached
    /// table. An unknown listing is never covered.
    pub(crate) fn settle_coverage(&mut self, covers: impl Fn(&ObjectKey) -> bool) {
        for record in &mut self.records {
            if record.covered.is_none() {
                record.covered = Some(
                    record
                        .mapped
                        .as_ref()
                        .is_some_and(|keys| keys.iter().all(&covers)),
                );
            }
        }
    }

    /// Whether the capture-wide `gone` latch stands: a record the ledger
    /// refused, or a process never proven exited.
    pub(crate) fn latches(&self) -> bool {
        self.overflow
            || self
                .records
                .iter()
                .any(|record| record.proof != ExitProof::Proven)
    }

    /// The records owed, as named skips, in pid order. A count still
    /// awaited reads unknown.
    pub(crate) fn owed(&self) -> Vec<Skipped> {
        let mut owed: Vec<&ExitRescan> = self
            .records
            .iter()
            .filter(|record| !record.silent())
            .collect();
        owed.sort_by_key(|record| (record.pid, record.admitted_ns));
        owed.into_iter().map(ExitRescan::skipped).collect()
    }

    pub(crate) fn records(&self) -> &[ExitRescan] {
        &self.records
    }

    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> bool {
        self.overflow
    }
}

/// Binds an unbound record to its process's leader exit: the earliest
/// final tally of its pid at or after the view's admission (an earlier
/// exit of that pid belongs to a predecessor; a later one to a
/// successor). Late tallies already held for that exit add to it.
fn bind_tally(tallies: &VecDeque<ExitCallTally>, record: &mut ExitRescan) {
    if record.exit_hook_ns.is_some() {
        return;
    }
    let Some(base) = tallies
        .iter()
        .filter(|tally| {
            !tally.late && tally.pid == record.pid && tally.hook_ts_ns >= record.admitted_ns
        })
        .min_by_key(|tally| tally.hook_ts_ns)
    else {
        return;
    };
    let hook = base.hook_ts_ns;
    record.exit_hook_ns = Some(hook);
    record.calls = base.calls.map_or(ExitCalls::Unknown, ExitCalls::Known);
    for late in tallies
        .iter()
        .filter(|tally| tally.late && tally.pid == record.pid && tally.hook_ts_ns == hook)
    {
        record.calls = add_calls(record.calls, late.calls);
    }
}

fn add_calls(calls: ExitCalls, more: Option<u64>) -> ExitCalls {
    match (calls, more) {
        (ExitCalls::Known(calls), Some(more)) => ExitCalls::Known(calls.saturating_add(more)),
        (ExitCalls::Awaiting, _) => ExitCalls::Awaiting,
        _ => ExitCalls::Unknown,
    }
}

#[cfg(test)]
#[path = "exit_rescan_tests.rs"]
mod tests;
