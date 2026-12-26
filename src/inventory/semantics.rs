//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private authority carried from retained Inventory inputs to a Detailed lane.

#[path = "semantics/joint.rs"]
mod joint;
#[cfg(test)]
#[path = "semantics/joint_cells.rs"]
mod joint_cells;
#[path = "semantics/selected.rs"]
pub(crate) mod selected;

#[allow(unused_imports)]
// Private Session service types; the ordinary driver remains inactive.
pub(crate) use joint::{
    EVENTS_STAGE_SATURATED_REASON, EVENTS_STAGE_SATURATED_SUBJECT,
    JOINT_FINISH_NO_PROGRESS_TIMEOUT, JOINT_FINISH_SETTLE_TIMEOUT, JointCommitRefusal,
    JointServiceMode, JointServiceProgress, JointWorkBudget, RUNNING_REARM_LIMIT,
    RUNNING_REARM_SUBJECT, RUNNING_REARM_WINDOW, RunningRearmRefusal,
};
pub(crate) use joint::{
    JointCommitIo, JointContinuationView, RetainedJointBirths, bind_semantic_callers_inner,
};
#[cfg(test)]
pub(crate) use joint::{
    JointMachineIo, JointNativeIo, JointOverloadCause, LiveJointMachine, MAX_UNPAID_VOID_YIELDS,
    StagingDetail, bind_collected_semantic_callers, scripted_finish_completes_posed_for_test,
    with_joint_commit_io_for_births_test, with_joint_commit_io_for_test,
};

use crate::attach::capture::NativeDomainId;
use crate::attach::image_query::ImageQueryRefusal;
use crate::attach::{
    AttachedSemanticSet, BackendSelection, ProducerDetachProgress, Scope, Session,
};
use crate::discovery::caller_registry::ModuleKey;
use crate::discovery::caller_registry::{OsProcessSource, now_ns};
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::identity::RetainedInventoryTarget;
use crate::events::CallsTaken;
use crate::process::PidPin;
use crate::run::{STOP_QUIESCE_BUDGET, StopState, TerminalQuiescence};
use crate::semantic_capture::{
    CoverageFailureCause, CurrentPartitionReceipt, CurrentReceiptRefusal, DroppedCalls, Endpoint,
    InvalidationScope, PhysicalSemanticGap, ReloadNotExcludedReport, SemanticCapture, TickLimits,
    TickOutcome, TickReport, union_reload_disclosures,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal,
};
use crate::semantics_objects::journal::JournalAdapter;
use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(test)]
use std::{cell::Cell, rc::Rc};

#[path = "semantics/refusal.rs"]
mod refusal;
pub(crate) use refusal::*;
#[path = "semantics/provider_batch.rs"]
mod provider_batch;
pub(crate) use provider_batch::*;
#[cfg(test)]
#[path = "semantics/lane_test_io.rs"]
mod lane_test_io;
#[cfg(test)]
pub(crate) use lane_test_io::*;
#[path = "semantics/ring_end.rs"]
mod ring_end;
#[cfg(test)]
pub(crate) use ring_end::read_to_end;
#[path = "semantics/refresh_stash.rs"]
mod refresh_stash;
pub(crate) use refresh_stash::*;
#[path = "semantics/admission_refusals.rs"]
mod admission_refusals;
pub(crate) use admission_refusals::*;
#[path = "semantics/report_lines.rs"]
mod report_lines;
pub(crate) use report_lines::*;
#[path = "semantics/lane_admission.rs"]
mod lane_admission;
#[path = "semantics/lane_loss_accounting.rs"]
mod lane_loss_accounting;
#[path = "semantics/lane_start.rs"]
mod lane_start;
#[path = "semantics/lane_stop.rs"]
mod lane_stop;
#[path = "semantics/lane_test_hooks.rs"]
mod lane_test_hooks;
#[path = "semantics/lane_tick.rs"]
mod lane_tick;
#[path = "semantics/terminal_drain.rs"]
mod terminal_drain;
pub(crate) use terminal_drain::*;
#[path = "semantics/start_refused.rs"]
mod start_refused;
pub(crate) use start_refused::*;
#[path = "semantics/capture_summary.rs"]
mod capture_summary;
#[path = "semantics/lane_semantic_stop.rs"]
mod lane_semantic_stop;
pub(crate) use capture_summary::*;

#[path = "semantics/lane/stop_record.rs"]
mod stop_record;
use stop_record::StopRecord;
#[path = "semantics/lane/wind_down.rs"]
mod wind_down;
use wind_down::WindDown;
#[path = "semantics/lane/coverage_latch.rs"]
mod coverage_latch;
use coverage_latch::CoverageLatch;
#[path = "semantics/lane/commit_cadence.rs"]
mod commit_cadence;
use commit_cadence::CommitCadence;
#[path = "semantics/lane/call_shed.rs"]
mod call_shed;
use call_shed::CallShed;
#[path = "semantics/lane/ring_loss.rs"]
mod ring_loss;
use ring_loss::RingLoss;
#[path = "semantics/lane/length_loss.rs"]
mod length_loss;
use length_loss::LengthLoss;
#[path = "semantics/lane/live_gate.rs"]
mod live_gate;
use live_gate::LiveGate;
#[path = "semantics/lane/scan_ledger.rs"]
mod scan_ledger;
use scan_ledger::ScanLedger;
#[path = "semantics/lane/live_tally.rs"]
mod live_tally;
use live_tally::LiveTally;
#[path = "semantics/lane/drain_account.rs"]
mod drain_account;
use drain_account::DrainAccount;
#[cfg(test)]
#[path = "semantics/lane/substitute.rs"]
mod substitute;
#[cfg(test)]
use substitute::Substitute;
#[cfg(test)]
#[path = "semantics/lane/joint_script.rs"]
mod joint_script;
#[cfg(test)]
use joint_script::JointScript;
#[cfg(test)]
#[path = "semantics/lane/scripted_counts.rs"]
mod scripted_counts;
#[cfg(test)]
use scripted_counts::ScriptedCounts;

pub(crate) use crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset;

/// Fault-injection sites for the Joint Finish latch tests. Each variant
/// names a real `Err` site on the machine Finish path; the machine returns
/// that site's error once when armed. Defined beside the lane because the
/// joint module boundary is owned by another task.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishSite {
    ValidateOwner,
    DiscoveryDomain,
    CompleteFinish,
    MissingReceipt,
    PendingReport,
    PendingPhase,
}

/// Bound on retryable `ProviderStorage` refusals inside one Joint Finish.
/// The counter is never reset; the 100th refusal latches the disposition.
pub(crate) const JOINT_FINISH_STORAGE_RETRIES: u16 = 100;

/// Calibration anchor for the wall-time bound on consecutive
/// no-progress Audited polls inside one Joint Finish: polls that spend
/// no budget action and publish nothing. The count itself no longer
/// trips; `JOINT_FINISH_NO_PROGRESS_TIMEOUT` (10 ms times this limit,
/// about 6 s) trips instead, and the consecutive-stall count stays a
/// diagnostic. Matches the cells' established wedge threshold;
/// legitimate stalls are handfuls of polls over milliseconds.
pub(crate) const JOINT_FINISH_NO_PROGRESS_LIMIT: u32 = 600;

/// Grant half of the Finish Q guard (machine `drive_finish`): the Q's
/// retained grant, or the machine's first genuine Raw-minted grant after a
/// grant-less observation. STOP may precede the first Joint admission, so a
/// grant-less Q plus an own-producers grant stays admissible.
pub(crate) fn finish_grant_admissible(
    q: &crate::attach::CollectedFinishQ,
    grant: &crate::semantics_objects::journal::SessionDrainGrant,
    producers: &crate::attach::SessionDrainProducers,
) -> bool {
    q.matches_retained_grant(grant)
        || (q.observed_without_grant() && grant.matches_producers(producers))
}

/// One optional Detailed lane: the Session owner, H0 `SemanticCapture`
/// driver and proof-bearing batch supplier. Without a live Session (no
/// manifests, or a refused startup) every H0-driving method refuses
/// honestly and broad Inventory is preserved; only a live lane drives
/// H0 collect→audit→route, and no other `SemanticCall` producer exists.
pub(crate) struct AttestedSemanticLane {
    subset: AttestedSubset,
    domain: NativeDomainId,
    live: Option<Box<LiveLane>>,
    startup_failed: bool,
    /// What the lane's stop may claim.
    stop: StopRecord,
    /// Whether the finished lane is held for exit or may be handed on.
    wind_down: WindDown,
    /// The shell's copy of the coverage cause.
    coverage: CoverageLatch,
    /// What tells the driver when to commit.
    cadence: CommitCadence,
    /// Calls taken from the ring.
    calls_taken: CallsTaken,
    /// Calls shed without a route.
    shed: CallShed,
    /// EVENTS ring loss.
    ring_loss: RingLoss,
    /// Length-stash losses.
    length_loss: LengthLoss,
    /// The substituted H0 I/O and the seams beside it.
    #[cfg(test)]
    sub: Substitute,
    /// Scripted joint-machine answers.
    #[cfg(test)]
    script: JointScript,
    /// Posed stop counts.
    #[cfg(test)]
    posed: ScriptedCounts,
}

/// The live lane: the owned Detailed `Session` (the sole retained EVENTS
/// cursor, maps and links), its H0 `SemanticCapture` driver, the sealed
/// attachment receipt, and the terminal ownership state. Counts only;
/// no record contents ever leave the H0 path.
pub(crate) struct LiveLane {
    session: Session,
    capture: SemanticCapture,
    attached: AttachedSemanticSet,
    /// Whether H0 may still collect.
    gate: LiveGate,
    /// Lifetime counts.
    tally: LiveTally,
    /// Which scan refusals count.
    scans: ScanLedger,
    /// Cuts and the terminal drain's verdict.
    drain: DrainAccount,
    stashed_refresh: RefreshReceiptStash,
    /// Lazy, paid from the canonical registry pool at the initial Joint
    /// service. The ordinary driver does not select it in this slice.
    joint_machine: Option<joint::LiveJointMachine>,
}

impl std::fmt::Debug for LiveLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLane")
            .field("attached", &self.attached)
            .field("gated", &self.gate.gated())
            .field("finished", &self.gate.finished())
            .field("ticks", &self.tally.ticks())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AttestedSemanticLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttestedSemanticLane(<retained>)")
    }
}

/// Tests-only live-derived lifetime counts for the honest stop
/// disclosure: substituted lanes carry no live Session to read.
/// Shed is not scripted: it stays lane-level and real.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScriptedStopCounts {
    pub(crate) refusal_counts: [u64; 12],
    pub(crate) collected_calls: u64,
    pub(crate) joined_calls: u64,
    pub(crate) scan_refusals: u64,
    /// Settle-ledger overflow refusals behind the stop gap's
    /// "not settled" note.
    pub(crate) overflow_refusals: u64,
}

/// Tests-only Joint drive state: lane live/gated/finished/ticks plus the
/// machine's retained phase/demand, in-flight work, prepared base and
/// last Staging diagnosis.
#[cfg(test)]
type JointDriveState = (
    bool,
    bool,
    bool,
    u64,
    &'static str,
    &'static str,
    Option<(usize, usize)>,
    u64,
    Option<joint::StagingDetail>,
);

/// Tests-only lane-shell drop spy: bumped when a spied shell
/// drops. Production builds have no `Drop` here at all.
#[cfg(test)]
impl Drop for AttestedSemanticLane {
    fn drop(&mut self) {
        if let Some(spy) = &self.sub.drop_spy {
            spy.set(spy.get() + 1);
        }
    }
}

#[cfg(test)]
#[path = "semantics/start_refused_line_tests.rs"]
mod start_refused_line_tests;

#[cfg(test)]
#[path = "semantics/refresh_stash_tests.rs"]
mod refresh_stash_tests;

#[cfg(test)]
#[path = "semantics/terminal_drain_tests.rs"]
mod terminal_drain_tests;

#[cfg(test)]
#[path = "semantics/last_reading_tests.rs"]
mod last_reading_tests;

#[cfg(test)]
#[path = "semantics/joint_terminal_tests.rs"]
mod joint_terminal_tests;

#[cfg(test)]
mod bootstraps_line_tests {
    use super::*;

    /// The seal-bootstrap line reports retained takes that
    /// succeeded across drift beside the failure arms.
    #[test]
    fn joint_bootstraps_line_reports_take_drift_tolerated() {
        let counts = crate::semantics_objects::journal::SealBootstrapCounts::default();
        // Arity follows the additive cadence-sweep field; both
        // assertions below are untouched.
        let line = joint_bootstraps_line(&counts, 7, Default::default());
        assert!(
            line.contains("take_drift_tolerated=7"),
            "tolerated takes ride the bootstrap line: {line}"
        );
        let idle = joint_bootstraps_line(&counts, 0, Default::default());
        assert!(
            idle.contains("take_drift_tolerated=0"),
            "zero stays explicit: {idle}"
        );
    }

    /// The seal-bootstrap line reports take-refresh keys
    /// re-scanned by cadence sweeps beside the failure arms.
    #[test]
    fn joint_bootstraps_line_reports_take_refresh_scans() {
        let counts = crate::semantics_objects::journal::SealBootstrapCounts::default();
        let refresh = crate::semantic_capture::TakeRefreshCounts {
            scans: 3,
            yields: 4,
            dropped: 5,
            deferred: 6,
            restarts: 7,
            late_reads: 8,
        };
        let line = joint_bootstraps_line(&counts, 0, refresh);
        assert!(
            line.contains("take_refresh_scans=3"),
            "swept keys ride the bootstrap line: {line}"
        );
        for named in [
            "take_refresh_yields=4",
            "take_refresh_dropped=5",
            "take_refresh_deferred=6",
            "take_refresh_restarts=7",
            " late_reads=8 ",
        ] {
            assert!(
                line.contains(named),
                "cadence gaps ride the bootstrap line by name: {line}"
            );
        }
        let idle = joint_bootstraps_line(&counts, 0, Default::default());
        assert!(
            idle.contains("take_refresh_scans=0"),
            "zero stays explicit: {idle}"
        );
    }
}
