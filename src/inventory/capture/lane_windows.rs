//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// The per-pass and per-tick windows (ruling D9: provisional until the M1
/// and M5 measurements re-ratify them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LaneWindows {
    /// Attach attempts per pass, and the pass's attach budget, on the
    /// Singles backend (old kernels: this quantum is unchanged).
    pub extend_entries: usize,
    pub extend_budget: Duration,
    /// The same quantum on the Multi backend: the endpoint ceiling, so the
    /// 4 s wall budget binds instead of the entry count (v0.8.0 attach
    /// cadence: measured 19-45 us/site at 1-5 mappers, ~1.8 s for the
    /// 20167-endpoint desktop demand, well inside the wall; OD29 raise).
    pub multi_extend_entries: usize,
    pub multi_extend_budget: Duration,
    /// Attach attempts per inter-pass/collection tick, and the tick's
    /// attach budget, on Singles: ticks drain the deferred backlog in
    /// small bounded quanta without regressing loop tick time (10 ms,
    /// one SERVICE_TICK, plus one single-entry attach; the entry bound
    /// is a safety cap, the wall binds).
    pub tick_extend_entries: usize,
    pub tick_extend_budget: Duration,
    /// The same tick quantum on Multi: up to 1024 entries of admission
    /// within 10 ms, then whole links with the deadline checked only
    /// between them — the first link always starts once admission
    /// finishes in time, so a tick costs admission plus one link (8-96
    /// sites sized near the 200 ms link target: about 22 ms at
    /// 227 us/site, about 190 ms in the harsh ~2 ms/site regime).
    pub multi_tick_extend_entries: usize,
    pub multi_tick_extend_budget: Duration,
    /// CALLER_USE rows per witness read, and its budget.
    pub witness_rows: usize,
    pub witness_budget: Duration,
    /// Lifecycle records per discovery quantum, and its budget.
    pub discovery_records: usize,
    pub discovery_budget: Duration,
    /// Discovery quanta one pass may stage before it moves on (the ticks
    /// between passes take the rest).
    pub pass_quanta: usize,
    /// How long stop waits for the probes to detach before it reads
    /// `retirement: unsettled`: the base, plus the backend's share for
    /// every kernel link it must close ([`RetirementLoad`]), up to the cap.
    /// The shares are upper bounds of a measured close, keyed by the
    /// backend the capability probe chose (never by kernel version): a
    /// close that finishes early ends the wait at once, so only an
    /// under-estimate costs (a false `unsettled`).
    /// The pre-output wait is at most `retirement_cap` (R-C51-4: about
    /// 10 s, so a supervisor's grace — k8s 30 s, systemd 90 s — always
    /// sees the report); the rest of the detach runs after it.
    pub retirement_base: Duration,
    /// How long stop keeps draining the lifecycle ring before its terminal
    /// read, and then keeps reading for a terminal CALLER_USE sweep to
    /// complete (a read that stops mid-sweep proves no clean instant).
    pub terminal_sweep_budget: Duration,
    /// Singles: one close per link, each waiting on its own kernel grace
    /// periods (C5.11 measurements: 18 ms on 5.15, 32-35 ms idle on 6.12
    /// and 7.x, 50-95 ms on a loaded 7.0 host).
    pub retirement_per_link: Duration,
    /// Multi: one close per group link, one grace period each (5-57 ms
    /// measured for a 64-offset group) ...
    pub retirement_per_group_link: Duration,
    /// ... plus each member's per-mm unregister walk (0.5-6 ms measured
    /// per offset with up to 500 processes mapping the provider).
    pub retirement_per_group_endpoint: Duration,
    pub retirement_cap: Duration,
    /// Lifecycle records the lane may hold, drained but not yet staged,
    /// while a pass's collection runs (C5.7). A strict bound: each quantum
    /// is capped at the room left, and at the bound the collection ticks
    /// stop draining; the ring keeps the rest, and what it cannot hold is
    /// counted lost by the kernel, never dropped here.
    pub held_records: usize,
    /// Discovery quanta (batch shells) the lane may hold alongside those
    /// records. An empty quantum charges zero records but its shell still
    /// costs memory, so without this bound a quiet capture's slow
    /// collection would hold one more batch per tick without end (Sol
    /// F4). Twice the record bound: record-carrying quanta number at most
    /// `held_records` — each holds at least one record — so a record flow
    /// still fills the record bound first; only zero-record-dominated
    /// ticks stop here, under the same posture (the ring keeps the rest,
    /// and what it cannot hold is counted lost by the kernel, never
    /// dropped here). Staging with the pass frees both bounds.
    pub held_batches: usize,
}

/// The longest stop waits for the probes to detach before it writes the
/// report (R-C51-4). Past it the report reads `retirement: unsettled` and
/// the detach finishes after the report, interruptible by a further stop
/// once one was already counted.
pub(crate) const PRE_OUTPUT_RETIREMENT_WAIT: Duration = Duration::from_secs(10);

impl LaneWindows {
    pub(crate) const PROVISIONAL: Self = Self {
        extend_entries: 512,
        extend_budget: Duration::from_millis(250),
        multi_extend_entries: 32768,
        multi_extend_budget: Duration::from_secs(4),
        tick_extend_entries: 64,
        tick_extend_budget: Duration::from_millis(10),
        multi_tick_extend_entries: 1024,
        multi_tick_extend_budget: Duration::from_millis(10),
        witness_rows: 8192,
        witness_budget: Duration::from_millis(100),
        discovery_records: 256,
        discovery_budget: Duration::from_millis(10),
        pass_quanta: 64,
        retirement_base: Duration::from_secs(5),
        terminal_sweep_budget: Duration::from_millis(500),
        retirement_per_link: Duration::from_millis(150),
        retirement_per_group_link: Duration::from_millis(100),
        retirement_per_group_endpoint: Duration::from_millis(10),
        retirement_cap: PRE_OUTPUT_RETIREMENT_WAIT,
        // 32,768 records of 920 B: at most about 29 MiB of user memory
        // (strict, allocated only as records arrive), over 16 s of a
        // 1,000 execs/s host (two records per short-lived exec) behind
        // one collection or the startup drain. Sized from a measured
        // startup under heavy churn: about 28,400 records arrived before
        // the first pass (8,192 held + 2,259 in the 2 MiB ring + 17,977
        // lost); with the 8 MiB ring (~9,100 records) this keeps about
        // 1.5x margin. This userspace bound is separate from the kernel
        // lifecycle ring: the ring keeps what this bound cannot hold, and
        // what it cannot hold is counted lost by the kernel.
        held_records: 32_768,
        // 65,536 batch shells (each about a hundred bytes: two stamps,
        // flags, and an empty record vector): at most about 6.6 MiB
        // beside the record bound, however long the collection runs.
        held_batches: 65_536,
    };

    /// The stop's retirement budget for `load`.
    pub(crate) fn retirement_budget(&self, load: RetirementLoad) -> Duration {
        let times = |share: Duration, count: usize| {
            u32::try_from(count)
                .ok()
                .and_then(|count| share.checked_mul(count))
                .unwrap_or(self.retirement_cap)
        };
        let share = match load.backend {
            AttachBackend::Singles => times(self.retirement_per_link, load.links),
            AttachBackend::Multi => times(self.retirement_per_group_link, load.links)
                .saturating_add(times(self.retirement_per_group_endpoint, load.endpoints)),
        };
        self.retirement_base
            .saturating_add(share)
            .min(self.retirement_cap)
    }

    /// One pass's attach window on `backend`: the Singles quantum is
    /// the provisional 512 entries / 250 ms; the Multi quantum is the
    /// endpoint ceiling / 4 s, so the wall budget binds instead of the
    /// entry count (a busy desktop's 20167-endpoint demand attaches in
    /// ~1.8 s measured, well inside the wall).
    pub(super) fn extend_for(&self, backend: AttachBackend) -> ExtendWindow {
        let (entries, budget) = match backend {
            AttachBackend::Multi => (self.multi_extend_entries, self.multi_extend_budget),
            AttachBackend::Singles => (self.extend_entries, self.extend_budget),
        };
        ExtendWindow::new(entries, crate::clock::now() + budget)
            .expect("the provisional extend window is positive")
    }

    /// One tick's attach window on `backend` (v0.8.0 cadence): a small
    /// bounded quantum (Singles 64 / 10 ms, Multi 1024 / 10 ms) so
    /// inter-pass and collection ticks drain the deferred backlog. The
    /// window bounds admission; the first attach past it (one Singles
    /// entry, one Multi link) always starts, so a Multi tick costs
    /// admission plus one link, not 10 ms flat.
    pub(super) fn extend_for_tick(&self, backend: AttachBackend) -> ExtendWindow {
        let (entries, budget) = match backend {
            AttachBackend::Multi => (
                self.multi_tick_extend_entries,
                self.multi_tick_extend_budget,
            ),
            AttachBackend::Singles => (self.tick_extend_entries, self.tick_extend_budget),
        };
        ExtendWindow::new(entries, crate::clock::now() + budget)
            .expect("the provisional tick extend window is positive")
    }

    pub(super) fn witness(&self) -> ReadWindow {
        ReadWindow::new(self.witness_rows, crate::clock::now() + self.witness_budget)
            .expect("the provisional witness window is positive")
    }

    pub(super) fn discovery(&self) -> ReadWindow {
        self.discovery_at_most(self.discovery_records)
    }

    /// Keymeta Task 7 (spec §17.4): an INFO window for the stop's
    /// terminal cut — the normal discovery shape clamped to the
    /// retirement deadline, so the cut never starts a fresh window
    /// past the stop budget.
    pub(super) fn info_stop(&self, stop_deadline: Instant) -> ReadWindow {
        ReadWindow::new(
            self.discovery_records,
            (crate::clock::now() + self.discovery_budget).min(stop_deadline),
        )
        .expect("the provisional discovery window is positive")
    }

    /// A discovery window of at most `records` (at least one) records.
    pub(super) fn discovery_at_most(&self, records: usize) -> ReadWindow {
        ReadWindow::new(
            self.discovery_records.min(records).max(1),
            crate::clock::now() + self.discovery_budget,
        )
        .expect("the provisional discovery window is positive")
    }
}

/// What a stop must close: every kernel link the capture holds (lifecycle
/// roots included) on its backend, and the endpoints in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetirementLoad {
    pub backend: AttachBackend,
    pub links: usize,
    pub endpoints: usize,
}

/// The service tick between passes (plan §1 C5.1 invariant 3) and while
/// a pass's collection runs on its worker thread (C5.7, ruling D8).
pub(crate) const SERVICE_TICK: Duration = Duration::from_millis(10);
