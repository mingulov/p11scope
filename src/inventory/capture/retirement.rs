//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// How the native capture's retirement ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Retirement {
    /// Every link had its close attempt within the budget.
    Closed(CleanupSummary),
    /// The budget passed first (or polling failed): the probes may still
    /// be attached when the document is written.
    Unsettled(String),
}

impl Retirement {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Retirement::Closed(_) => "closed",
            Retirement::Unsettled(_) => "unsettled",
        }
    }
}

/// Whether an INFO cut may mark terminal (spec §17.4): retirement
/// transferred, no poll error, and a clean cleanup — no failed
/// closes, no retained links. The ownership transfer alone never
/// qualifies: a cleanup that retained links leaves the cut
/// provisional like any unsettled retirement.
pub(super) fn info_cut_settled(
    retired: bool,
    poll_error: &Option<String>,
    cleanup: Option<&CleanupSummary>,
) -> bool {
    retired
        && poll_error.is_none()
        && cleanup.is_some_and(|cleanup| cleanup.failures.is_empty() && cleanup.retained_links == 0)
}

/// One retirement outcome for both stop drivers: the blocking and
/// cooperative paths classify the same inputs the same way. A
/// completed transfer closes (carrying its cleanup, INFO teardown
/// fields included). Anything else reads unsettled with detach
/// completion carried separately from the ownership transfer: a
/// completed detach with teardown still pending names both, a
/// scrub still waiting for detach leaves the detach outcome bare,
/// and a failing scrub carries its concrete error across the
/// timeout instead of hiding behind a bare detach stall.
pub(crate) fn classify_retirement(
    detach_done: bool,
    retired: bool,
    poll_error: Option<String>,
    cleanup: Option<CleanupSummary>,
    scrub: &InfoTeardown,
    budget: Duration,
) -> Retirement {
    match (retired, poll_error, cleanup) {
        (true, _, Some(cleanup)) => Retirement::Closed(cleanup),
        (true, _, None) => Retirement::Closed(CleanupSummary::default()),
        (false, Some(error), _) => {
            Retirement::Unsettled(with_scrub_outcome(error, scrub, detach_done))
        }
        (false, None, _) if detach_done => Retirement::Unsettled(with_scrub_outcome(
            format!(
                "the probes detached but INFO teardown did not complete within {} ms",
                budget.as_millis()
            ),
            scrub,
            detach_done,
        )),
        (false, None, _) => Retirement::Unsettled(with_scrub_outcome(
            format!("the probes did not detach within {} ms", budget.as_millis()),
            scrub,
            detach_done,
        )),
    }
}

/// The retirement scope-gap suffix follows the detach outcome: a
/// completed detach never warns that probes may still be attached —
/// the detached probes are only reclaimed after the document — while
/// an unconfirmed detach keeps the existing attachment warning.
pub(super) fn retirement_gap_suffix(detach_done: bool) -> &'static str {
    if detach_done {
        "; the detached Inventory probes are reclaimed (blocking) after it"
    } else {
        "; the document was written while the Inventory probes may still be attached, and they \
         are reclaimed (blocking) after it"
    }
}

/// An unsettled detach outcome with the live INFO scrub outcome
/// beside it: a proven scrub leaves the detach message alone, a
/// failing scrub carries its concrete error, a scrub in progress
/// reports its rows cleared, and a scrub still waiting for detach
/// adds nothing — it never started.
pub(super) fn with_scrub_outcome(base: String, scrub: &InfoTeardown, detach_done: bool) -> String {
    match scrub {
        InfoTeardown::Proven => base,
        InfoTeardown::Failed { error } => {
            format!("{base}; info stash scrub failed: {error}")
        }
        InfoTeardown::Pending { cleared } if detach_done => {
            format!("{base}; info stash scrub pending ({cleared} rows cleared)")
        }
        InfoTeardown::Pending { .. } => base,
    }
}

/// Ruling D3: Inventory has no quiescence protocol, so a native run never
/// reads settled.
pub(crate) const SETTLEMENT: &str = "unsettled";

/// What one native run reports beside the inventory document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaneSummary {
    pub retirement: Retirement,
    pub backend: LaneBackend,
    pub passes: u64,
    pub attached: usize,
    pub failed: usize,
    pub lifecycle: LifecycleTally,
    /// The run's lifecycle-ring high-water: the maximum fill any drain
    /// reported, including the terminal sweep. Timings telemetry only
    /// (the stop line), never schema.
    pub lifecycle_high_water_bytes: Option<u64>,
    /// From the end of the counting until the probes were removed.
    pub removal: Duration,
}

/// The lifecycle feed's own account (C5.7): what the lane drained, what the
/// kernel counted lost, and the recovery rescans losses scheduled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LifecycleTally {
    /// Lifecycle records drained from the ring.
    pub records: u64,
    /// The DISCOVERY ring-loss counter (`COUNTERS[0]`, records the kernel
    /// could not reserve) at the last readable health read.
    pub ring_loss: u64,
    /// Malformed lifecycle records at the last health read.
    pub malformed: u64,
    /// Discovery quanta that failed on an undecodable record.
    pub failed_quanta: u64,
    /// Passes started early because a loss was found.
    pub recovery_rescans: u64,
}

impl LifecycleTally {
    /// Absorbs one drained quantum; true when it shows a loss.
    pub(super) fn note_quantum(&mut self, batch: &DiscoveryBatch) -> bool {
        self.records += batch.records.len() as u64;
        if batch.failure.is_some() {
            self.failed_quanta += 1;
            return true;
        }
        false
    }

    /// Absorbs one witness read's health; true when a loss counter rose.
    pub(super) fn note_health(&mut self, batch: &WitnessBatch) -> bool {
        let mut rose = false;
        if let Some(ring_loss) =
            crate::attach::capture::ring_loss_rose(self.ring_loss, batch.health.discovery_counters)
        {
            self.ring_loss = ring_loss;
            rose = true;
        }
        if batch.health.malformed_discovery > self.malformed {
            self.malformed = batch.health.malformed_discovery;
            rose = true;
        }
        rose
    }
}

/// A stopped lane: the events and summary its stop staged, and the capture
/// itself, which the caller drops only after the final sinks are written
/// (an unsettled retirement's drop blocks).
pub(crate) struct Stopped<L> {
    pub events: Vec<CallerEvent>,
    pub summary: LaneSummary,
    /// Held only so the caller drops it after the output.
    #[cfg_attr(not(test), allow(dead_code))]
    pub capture: L,
}
