//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
//! * the provider listing is the failed scan's own: its complete listing,
//!   or — when the only gap is the closing generation check that the same
//!   exit failed — the listing of its first successful maps read. A
//!   mapping the process made after that read is a loader event: any
//!   loader record of its pid at or after the scan's start (or a lost
//!   loader record) leaves the record unsilenced.
//!
//! The ledger rides the capture's one [`CaptureWorkBudget`]: every
//! production scan already threads that budget, so no scan can file into
//! a ledger the engine never reads.
//!
//! [`CaptureWorkBudget`]: crate::discovery::scan::CaptureWorkBudget

use std::collections::{BTreeSet, VecDeque};

use scopekit_procfs::maps::ObjectKey;

use crate::discovery::scan::Skipped;
use crate::history::ExitCallTally;
use crate::process::ProcessViewId;

/// Most records one capture holds. A record past it is refused and the
/// caller latches the capture-wide `gone` instead: never a silent drop.
pub(crate) const EXIT_RESCAN_LIMIT: usize = 4096;

/// Most loader witnesses (pid, hook time) kept. Past it the ledger
/// trusts no listing: every record stays unsilenced.
pub(crate) const LOADER_WITNESS_LIMIT: usize = 4096;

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
    /// Whether every listed provider file had an attached table, and no
    /// later loader event of the pid could have mapped another, at the
    /// engine's last settle; `None` until settled.
    pub(crate) covered: Option<bool>,
    /// Monotonic time just before the failed scan read the maps its
    /// listing came from; `None` when unknown (any loader event of the
    /// pid then counts).
    pub(crate) scan_ns: Option<u64>,
    /// Whether every listed provider file had an attached table, judged
    /// once at the first settle after the record was filed (the plan
    /// nearest the exit; a later retirement of the file's tables must
    /// not un-cover it). `None` until then.
    pub(crate) listing_covered: Option<bool>,
    /// The executable path the view sampled at a live scan start: `None`
    /// when never sampled, `Some(None)` when every sample failed.
    /// Never re-read from the exiting process.
    pub(crate) executable: Option<Option<String>>,
    /// The view's id was released (any removal path): the id may now
    /// name another process, so only the pid and start time decide.
    pub(crate) view_released: bool,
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
            scan_ns: None,
            listing_covered: None,
            executable: None,
            view_released: false,
        }
    }

    /// The monotonic time the failed scan started reading maps.
    pub(crate) fn with_scan_ns(mut self, scan_ns: Option<u64>) -> Self {
        self.scan_ns = scan_ns;
        self
    }

    /// The executable the view sampled at a live scan start.
    pub(crate) fn with_executable(mut self, executable: Option<Option<String>>) -> Self {
        self.executable = executable;
        self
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
    /// Loader events (pid, hook time) seen by loader discovery.
    witnesses: BTreeSet<(u32, u64)>,
    witness_overflow: bool,
    /// The provider files of the last exiting scan's first successful
    /// maps read, by pid: what its closing bracket cleared.
    first_read: Option<(u32, Option<Vec<ObjectKey>>)>,
    /// Metrics captures (no exit taps, no call tally): no record is
    /// held; the v0.7.2 mem-`gone` rule applies.
    off: bool,
}

impl ExitRescanLedger {
    /// No records from now on (metrics captures).
    pub(crate) fn switch_off(&mut self) {
        self.off = true;
    }

    pub(crate) fn is_off(&self) -> bool {
        self.off
    }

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
            held.listing_covered = None;
            held.scan_ns = match (held.scan_ns, record.scan_ns) {
                (Some(held), Some(new)) => Some(held.min(new)),
                _ => None,
            };
            if held.executable.is_none() {
                held.executable = record.executable;
            }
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

    /// The engine retired `view` (pid `pid`, start time `start_time`):
    /// a pending record of that same generation is decided now, proven
    /// or not.
    pub(crate) fn settle_retired(
        &mut self,
        view: ProcessViewId,
        pid: u32,
        start_time: Option<u64>,
        proven: bool,
    ) {
        for record in &mut self.records {
            if record.view == view
                && !record.view_released
                && record.pid == pid
                && record.start_time == start_time
                && record.proof == ExitProof::Pending
            {
                record.proof = if proven {
                    ExitProof::Proven
                } else {
                    ExitProof::Unproven
                };
            }
        }
    }

    /// The scan of `pid` whose mem open failed as an exit keeps the
    /// provider files of its first successful maps read here, before
    /// its closing bracket may clear them. One slot: the engine takes it
    /// right after that scan.
    /// `None` keys: that read lost a provider object or was cut short.
    pub(crate) fn stash_first_read(&mut self, pid: u32, keys: Option<Vec<ObjectKey>>) {
        self.first_read = Some((pid, keys));
    }

    /// Takes the stashed first-read listing when it is `pid`'s and
    /// complete; `None` otherwise (coverage unknown).
    pub(crate) fn take_first_read(&mut self, pid: u32) -> Option<Vec<ObjectKey>> {
        match self.first_read.take() {
            Some((stashed, Some(mut keys))) if stashed == pid => {
                keys.sort_unstable();
                keys.dedup();
                Some(keys)
            }
            _ => None,
        }
    }

    /// A loader event of `pid` at `hook_ts_ns`: the process may have
    /// mapped another provider file then.
    pub(crate) fn note_loader_witness(&mut self, pid: u32, hook_ts_ns: u64) {
        if self.witnesses.contains(&(pid, hook_ts_ns)) {
            return;
        }
        if self.witnesses.len() >= LOADER_WITNESS_LIMIT {
            self.witness_overflow = true;
            return;
        }
        self.witnesses.insert((pid, hook_ts_ns));
    }

    /// Settles every record's coverage against what is attached now:
    /// `covers` answers whether one provider file has an attached table;
    /// `witnesses_complete` is false once any loader record was lost. An
    /// unknown listing is never covered, and neither is a listing a later
    /// loader event of the pid (or a lost one) may have outdated.
    pub(crate) fn settle_coverage(
        &mut self,
        covers: impl Fn(&ObjectKey) -> bool,
        witnesses_complete: bool,
    ) {
        let trusted = witnesses_complete && !self.witness_overflow;
        for record in &mut self.records {
            let listing_covered = *record.listing_covered.get_or_insert_with(|| {
                record
                    .mapped
                    .as_ref()
                    .is_some_and(|keys| keys.iter().all(&covers))
            });
            let later_load = self
                .witnesses
                .range((record.pid, record.scan_ns.unwrap_or(0))..=(record.pid, u64::MAX))
                .next()
                .is_some();
            record.covered = Some(listing_covered && trusted && !later_load);
        }
    }

    /// Every count reads unknown (the EVENTS ring lost records).
    pub(crate) fn forget_counts(&mut self) {
        for record in &mut self.records {
            record.calls = ExitCalls::Unknown;
        }
    }

    /// `view`'s id was released: its records stop answering to that id.
    pub(crate) fn release_view(&mut self, view: ProcessViewId) {
        for record in &mut self.records {
            if record.view == view {
                record.view_released = true;
            }
        }
    }

    /// Capture end: decides every record still pending with one final
    /// exit proof (`prove`); unproven, it keeps the capture-wide latch.
    pub(crate) fn settle_unretired(&mut self, mut prove: impl FnMut(&ExitRescan) -> bool) {
        for record in &mut self.records {
            if record.proof == ExitProof::Pending {
                record.proof = if prove(record) {
                    ExitProof::Proven
                } else {
                    ExitProof::Unproven
                };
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
