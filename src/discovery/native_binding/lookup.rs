//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Live and retained callers, holder scans and current bindings.

use super::*;

/// The adapter's live incarnation for one pid, as the binder sees it.
pub(crate) struct LiveCaller<'a, Pin> {
    pub id: CallerId,
    pub first_seen_ns: u64,
    /// When a later look found its program unchanged.
    pub unchanged_ns: Option<u64>,
    pub pin: &'a Pin,
}

/// One retained incarnation for a pid, as the binder's unambiguous
/// post-exit fallback sees it: the scan-time identity (PID plus start
/// time and exe identity) with its monotonic lifetime. The binder binds
/// through it only when exactly one retained incarnation held the row's
/// tgid when the row was read (a later holder without a recorded reuse
/// does not void the binding) and the row's instant falls inside its
/// lifetime; a reuse recorded at or after the admission voids it. The
/// coordinator runs this fallback under PID scope only.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RetainedCaller {
    pub id: CallerId,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub retired: bool,
    pub start_time: Option<u64>,
    pub exe_present: bool,
    pub exec_observed: bool,
    pub lifecycle: CallerLifecycle,
}

/// What one bounded per-PID holder scan decided: the scan resolved
/// (`Found`), the scan completed with zero or several holders
/// (`Absent`, never the oldest), or the scan did not run to completion
/// past the holder-scan allowance (`Deferred`, retried on a later
/// batch). Every holder inspection costs one leaf unit; 64 units are
/// one visit credit under INV-2, so a scan of `n` holders charges `n`
/// units against the staging's holder pool and defers past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HolderScan<T> {
    Found(T),
    Absent,
    Deferred,
}

/// The live-incarnation lookup the binder reads (the caller adapter).
pub(crate) trait CallerLookup<Pin> {
    fn live_caller(&self, pid: u32) -> Option<LiveCaller<'_, Pin>>;
    /// Every retained incarnation (live plus retired-with-evidence) for
    /// `pid`. The default is none: lookups without retained history keep
    /// the live-only behavior and stay unbound on exit.
    fn retained_callers(&self, _pid: u32) -> Vec<RetainedCaller> {
        Vec::new()
    }
    /// The proven incarnation of `pid` whose kernel-witnessed leader
    /// lifetime contains `event_ns`, as a retained snapshot whose
    /// `first_seen_ns..last_seen_ns` is that proven interval (the
    /// instant its leader was proven alive, then its own leader exit).
    /// No other process can hold a tgid while its leader lives. The
    /// default is none. Resolves only when exactly one proven
    /// interval contains the event: overlapping holders refuse with
    /// no snapshot, never the oldest.
    fn exit_witnessed_caller(&self, _pid: u32, _event_ns: u64) -> Option<RetainedCaller> {
        None
    }
    /// [`Self::exit_witnessed_caller`] against the holder-scan
    /// allowance: lookups without a pool keep the legacy verdict and
    /// never defer. The binder reads through this; the production gate
    /// overrides it with the charged scan.
    fn try_exit_witnessed_caller(&self, pid: u32, event_ns: u64) -> HolderScan<RetainedCaller> {
        match self.exit_witnessed_caller(pid, event_ns) {
            Some(witnessed) => HolderScan::Found(witnessed),
            None => HolderScan::Absent,
        }
    }
}

/// The current exit-witness holder for decide-time revalidation: the
/// unique proven incarnation of `pid` whose kernel-witnessed interval
/// contains `event_ns` right now, or `None` when zero or several do.
/// Health-independent: the row carries the health of the read that
/// produced it, checked separately at decision time.
pub(crate) trait ExitWitnessValidator {
    fn current_holder(&self, _pid: u32, _event_ns: u64) -> Option<CallerId> {
        None
    }
    /// [`Self::current_holder`] against the holder-scan allowance:
    /// validators without a pool keep the legacy verdict and never
    /// defer. The binder decides through this; the production gate
    /// overrides it with the charged scan.
    fn try_current_holder(&self, pid: u32, event_ns: u64) -> HolderScan<CallerId> {
        match self.current_holder(pid, event_ns) {
            Some(holder) => HolderScan::Found(holder),
            None => HolderScan::Absent,
        }
    }
}

impl<Source: ProcessSource> CallerLookup<Source::Pin> for CallerAdapter<Source> {
    fn live_caller(&self, pid: u32) -> Option<LiveCaller<'_, Source::Pin>> {
        let (record, pin) = self.live_pin(pid)?;
        Some(LiveCaller {
            id: record.id,
            first_seen_ns: record.first_seen_ns,
            unchanged_ns: self.rechecked_ns(record.id),
            pin,
        })
    }

    fn retained_callers(&self, pid: u32) -> Vec<RetainedCaller> {
        self.records()
            .filter(|record| record.pid == pid)
            .map(|record| RetainedCaller {
                id: record.id,
                first_seen_ns: record.first_seen_ns,
                last_seen_ns: record.last_seen_ns,
                retired: record.retired,
                start_time: record.start_time,
                exe_present: record.exe.is_some(),
                exec_observed: record.exec_observed,
                lifecycle: record.lifecycle,
            })
            .collect()
    }
}

/// A current-image query for an already historically bound image.
#[derive(Clone, Copy)]
pub(crate) struct CurrentBindingRequest {
    pub caller: CallerId,
    pub pid: u32,
    pub image: DomainCookie,
    pub exec_id: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct CurrentBindingSighting {
    pub(super) request: CurrentBindingRequest,
    pub(super) first_seen_ns: u64,
    pub(super) sighted_ns: u64,
}

impl CurrentBindingSighting {
    pub(crate) fn sighted_ns(&self) -> u64 {
        self.sighted_ns
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CurrentBindingCheck {
    Pending,
    Proven,
    Rejected(UnboundReason),
}
