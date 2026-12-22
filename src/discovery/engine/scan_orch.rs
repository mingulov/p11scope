//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

mod deferred_scans;
mod view_rotation;

use self::deferred_scans::ScanShare;
pub(super) use self::deferred_scans::{DRAIN_SUBJECT, LOADER_ARMING_SUBJECT};

pub(super) type InventoryScan = (ProcessViewId, Vec<ScannedModule>, PinnedObjects);

/// Successful scans, pids whose rescan failed (the failure path published),
/// pids whose rescan the tick quantum deferred before it ran (nothing
/// published for the view itself; only the tick-level deferral skip), and
/// the tick's skips. Failed and deferred alike stay queued for retry; only
/// failed ones are settled losses.
pub(super) type InventoryScanOutcome = (
    Vec<InventoryScan>,
    BTreeSet<u32>,
    BTreeSet<u32>,
    Vec<Skipped>,
);

/// One scan plus its pins plus whether absence inside it is verified. The
/// `complete` flag is the scan-to-live-candidate boundary: only a memory
/// scan that ran unbounded (no stop before, during or after), refused no
/// new candidate, and emitted no truncating skip may retire previously
/// observed modules by absence. Broadening and pinning run after the
/// snapshot, so their own budget effects never rewrite the scan's verdict.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_and_pin_with(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
    teardown: &mut TeardownDeferralBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    scan: impl FnOnce(
        &ScanRequest<'_>,
        &ProcessView,
        &mut CaptureWorkBudget,
    ) -> std::result::Result<ScanOutcome, String>,
    reserve: Option<&mut crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)> {
    scan_and_pin_with_proof(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        teardown,
        cancel,
        |request, view, budget| {
            scan(request, view, budget).map(|outcome| (outcome, Vec::new(), BTreeSet::new()))
        },
        reserve,
        filing,
    )
    .map(|(modules, pins, complete, _, _)| (modules, pins, complete))
}

/// Phase-1 maps snapshots, shared with `inspect --system`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MapsSweep {
    pub(super) snapshots: Vec<(u32, MapsSnapshot)>,
}

impl MapsSweep {
    pub(super) fn record(&mut self, pid: u32, result: Result<Vec<MapEntry>, String>) {
        let snapshot = match result {
            Ok(entries) => MapsSnapshot::Read(entries),
            Err(_) => MapsSnapshot::Unavailable,
        };
        self.snapshots.push((pid, snapshot));
    }

    pub(super) fn attempted(&self) -> usize {
        self.snapshots.len()
    }

    pub(super) fn read(&self) -> usize {
        self.snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Read(_)))
            .count()
    }

    pub(super) fn unavailable_skip(&self) -> Option<Skipped> {
        let unavailable = self.attempted() - self.read();
        (unavailable != 0).then(|| {
            skip_dedup::DeferralReason::MapsSweepUnavailable {
                unavailable,
                attempted: self.attempted(),
            }
            .skipped("process maps sweep")
        })
    }

    /// Rarity ordering consumes advisory hints only. Unknown snapshots stay
    /// eligible as individual candidates, alongside successful snapshots
    /// with no provider hint. This projection is never mapping or absence
    /// authority: an admitted deep scan acquires its own retained view.
    /// Return the gap with the hints so both callers publish it even when
    /// none of these candidates can receive a deep-scan slot.
    pub(crate) fn into_selection(self) -> (SweepSnapshots, Option<Skipped>) {
        let (hints, _, skipped) = self.into_selection_with_unavailable();
        (hints, skipped)
    }

    /// [`Self::into_selection`] plus the pids whose snapshot was
    /// unavailable: C1b must not read an unavailable snapshot as a process
    /// mapping nothing.
    pub(crate) fn into_selection_with_unavailable(
        self,
    ) -> (SweepSnapshots, BTreeSet<u32>, Option<Skipped>) {
        let skipped = self.unavailable_skip();
        let unavailable: BTreeSet<u32> = self
            .snapshots
            .iter()
            .filter(|(_, snapshot)| matches!(snapshot, MapsSnapshot::Unavailable))
            .map(|(pid, _)| *pid)
            .collect();
        let hints = self
            .snapshots
            .into_iter()
            .map(|(pid, snapshot)| {
                let hints = match snapshot {
                    MapsSnapshot::Read(entries) => entries,
                    MapsSnapshot::Unavailable => Vec::new(),
                };
                (pid, hints)
            })
            .collect();
        (hints, unavailable, skipped)
    }
}

/// Shared initial/reconcile completion. Generic successful empty snapshots
/// stay valid for a noncold leader, but a Z leader needs actual survivor maps.
/// Stopped or unclassifiable rows remain unknown, without uncharged metadata.
pub(super) fn complete_maps_snapshot(
    pid: u32,
    initial: Result<Vec<MapEntry>, String>,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    if matches!(&initial, Ok(maps) if !maps.is_empty()) {
        return initial;
    }
    if let Some(reason) = budget.stopped_now() {
        return Err(reason.into());
    }
    if std::time::Instant::now() >= deadline {
        return Err("cold maps snapshot stage deadline exhausted".into());
    }
    if !process::snapshot_leader_is_zombie(pid, budget, deadline)? {
        return initial;
    }
    // No path below can recover the original empty snapshot on refusal.
    let maps = read_cold_maps_snapshot(pid, budget, deadline)?;
    if maps.is_empty() {
        return Err("cold member maps remain unavailable or empty".into());
    }
    Ok(maps)
}

/// The one loss an under-cap polling rescan can reveal (F1): a provider-free
/// process is never armed for loader events, so a provider it loads is found
/// only by the next poll, and calls to it before then went unobserved. A poll
/// that finds nothing lost nothing and publishes nothing.
pub(crate) const POLLED_PROVIDER_LOSS: &str = "a polling rescan found a provider in a process that was not armed for loader events; calls to it before this rescan were not observed";

pub(super) fn is_still_observed_module(found: &[ScannedModule], module: &ScannedModule) -> bool {
    found.iter().any(|current| {
        current.view == module.view
            && current.mount_namespace == module.mount_namespace
            && current.key == module.key
            && current.path == module.path
            && current.pre_copy_up == module.pre_copy_up
    })
}
