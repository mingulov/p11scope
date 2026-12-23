//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

/// Fixed accounting limit for the Engine's dedicated collected-graph pool.
/// Measured system-scale peak is 211,743,432 bytes (~202 MiB), which sits
/// in the 192–288 MiB band and therefore selects 384 MiB (recorded with
/// the T4c-2 sizing numbers).
pub(in crate::discovery::engine) const COLLECTED_GRAPH_POOL_BYTES: usize = 384 * 1024 * 1024;

/// Fixed accounting limit for the Engine's dedicated counter pool. It funds
/// one capture's terminal hold, keepalive, stages and reads under the same
/// envelope the growth cells prove at 512 MiB; the sizing test pins the
/// terminal, envelope and read legs at the host CPU count.
pub(crate) const COUNTER_POOL_BYTES: usize = 512 * 1024 * 1024;

/// Lap tracker for pending leader-exit assessments at Q (R-26 N1/OD-12).
/// `dirty` when a record queued a new assessment mid-lap, `at_q` while every
/// call of the lap observed transport at Q, `clean` counting consecutive
/// clean passes. A write-off needs two.
#[derive(Debug, Default)]
pub(in crate::discovery::engine) struct AssessmentLap {
    pub(in crate::discovery::engine) dirty: bool,
    pub(in crate::discovery::engine) at_q: bool,
    pub(in crate::discovery::engine) clean: u8,
}

pub(in crate::discovery::engine) type BatchStart =
    std::result::Result<Vec<QueuedDiscoveryRecord>, (anyhow::Error, Vec<QueuedDiscoveryRecord>)>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::discovery::engine) struct ModuleTiming {
    pub(in crate::discovery::engine) first_causal_ns: Option<u64>,
    pub(in crate::discovery::engine) attach_complete_ns: Option<u64>,
    pub(in crate::discovery::engine) lost: bool,
}

owned_state! {
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(in crate::discovery::engine) struct CausalTimings {
        modules: BTreeMap<PinnedTimingKey, ModuleTiming>,
        /// The longest time between a call that reported new functions and
        /// the last of their hooks.
        reported_ns: Option<u64>,
        invalidated: bool,
    }
}

impl CausalTimings {
    /// The discovery ring lost a record: no module's timing is known any more.
    pub(in crate::discovery::engine) fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    /// Every hook of the module's first attach has its completion time.
    pub(in crate::discovery::engine) fn is_complete(&self, module: &PinnedTimingKey) -> bool {
        self.modules
            .get(module)
            .is_some_and(|timing| timing.attach_complete_ns.is_some())
    }

    fn clear(timing: &mut ModuleTiming) {
        timing.lost = true;
        timing.first_causal_ns = None;
        timing.attach_complete_ns = None;
    }

    pub(in crate::discovery::engine) fn observe(
        &mut self,
        module: &PinnedTimingKey,
        timestamp_ns: u64,
    ) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated || timing.lost {
            Self::clear(timing);
            return;
        }
        timing.first_causal_ns = Some(
            timing
                .first_causal_ns
                .unwrap_or(timestamp_ns)
                .min(timestamp_ns),
        );
    }

    pub(in crate::discovery::engine) fn complete(
        &mut self,
        module: &PinnedTimingKey,
        timestamp_ns: u64,
    ) {
        let timing = self.modules.entry(module.clone()).or_default();
        if self.invalidated
            || timing.lost
            || timing
                .first_causal_ns
                .is_none_or(|first| first > timestamp_ns)
        {
            Self::clear(timing);
            return;
        }
        timing.attach_complete_ns = Some(
            timing
                .attach_complete_ns
                .unwrap_or(timestamp_ns)
                .max(timestamp_ns),
        );
    }

    /// A call at `reported_ns` made functions known whose last hook was in
    /// place at `hooked_ns`. Calls to them in between were not counted. This
    /// is known even of a module whose first attach had no such event.
    pub(in crate::discovery::engine) fn note_reported(&mut self, reported_ns: u64, hooked_ns: u64) {
        self.reported_ns = self.reported_ns.max(hooked_ns.checked_sub(reported_ns));
    }

    pub(in crate::discovery::engine) fn lose(&mut self, module: &PinnedTimingKey) {
        Self::clear(self.modules.entry(module.clone()).or_default());
    }

    pub(in crate::discovery::engine) fn invalidate(&mut self) {
        self.invalidated = true;
        self.modules.values_mut().for_each(Self::clear);
    }

    /// The capture-level gap: the maximum of the defined per-module gaps and
    /// `null` when none is defined (design §5.5). Subtraction is checked and a
    /// lost or invalidated module never contributes an invented zero.
    pub(in crate::discovery::engine) fn max_gap_ms(&self) -> Option<u64> {
        if self.invalidated {
            return None;
        }
        self.modules
            .values()
            .filter(|timing| !timing.lost)
            .filter_map(|timing| {
                timing
                    .attach_complete_ns?
                    .checked_sub(timing.first_causal_ns?)
            })
            .chain(self.reported_ns)
            .max()
            .map(|ns| ns / 1_000_000)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn gap_ns(&self, module: &PinnedTimingKey) -> Option<u64> {
        let timing = self.modules.get(module)?;
        (!timing.lost)
            .then_some((timing.first_causal_ns?, timing.attach_complete_ns?))
            .and_then(|(first, last)| last.checked_sub(first))
    }
}

/// Per-run wall-time budget for the owned-tree watch, in nanoseconds:
/// a run stops scanning further members once it has spent this long,
/// so mapping-heavy members cannot starve the frame's own discovery
/// behind megabytes of rescans. At least one eligible member scans
/// per run (progress); the rest wait for the next run. The per-member
/// backoff carries the steady-state bound (a 345 KB-maps shape drops
/// from 9.3 s to ~3 s of scan stage on backoff alone); this cap is the
/// backstop for pathological single scans, so it sits a hundredfold
/// above typical small-member scans (~1 ms) rather than inside loaded
/// test timing.
pub(crate) const OWNED_WATCH_RUN_BUDGET_NS: u64 = 100_000_000;

/// Attempted-I/O bytes below which one watch scan counts as cheap: an
/// unproductive cheap member keeps the 10 ms watch cadence instead of
/// backing off, so a small interpreted worker that loads its provider
/// a few hundred milliseconds after birth is still proven in time.
/// Only mapping-heavy members (their scans read more) back off.
/// Measured (charged attempted I/O per scan, local 7.0 host): a `sleep`
/// member 20 KB, a python worker with ssl/json/ctypes/hashlib/socket/
/// sqlite3 loaded 21 KB (6 KB of maps); the scan reads mostly the maps
/// text, so the 345 KB-maps shape the backoff exists for costs at
/// least 345 KB. The bound sits well above small interpreters and
/// below that shape.
pub(crate) const OWNED_WATCH_CHEAP_SCAN_BYTES: u64 = 128 * 1024;

/// How long one live discovery frame may work before it defers the rest of
/// its records, deferred loader scans, loader arming and export attach to
/// the next frame (H-1). A frame used to run all of it with no clock check —
/// 4-5.6 s ticks were measured — while EVENTS, signals, pause stops and
/// first-use attach waited. 100 ms is a tenth of the default profile frame
/// and half the trace frame; one item already started is always finished,
/// so a frame overruns by at most one item. Pause cycles and terminal
/// drains are never bounded by it: they must finish their causal work.
pub(crate) const LIVE_FRAME_WORK_BUDGET_NS: u64 = 100_000_000;
