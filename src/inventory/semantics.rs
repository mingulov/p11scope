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
use crate::process::PidPin;
use crate::run::{STOP_QUIESCE_BUDGET, StopState, TerminalQuiescence};
use crate::semantic_capture::{
    CoverageFailureCause, CurrentPartitionReceipt, CurrentReceiptRefusal, Endpoint,
    InvalidationScope, PhysicalSemanticGap, ReloadNotExcludedReport, SemanticCapture, TickLimits,
    TickOutcome, TickReport, union_reload_disclosures, unjoined_shed_counts,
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
    // Negative admission/legacy-Finish gate only. Completion requires the
    // constructor-private token from the matching actual publication below.
    collected_finish_requested: bool,
    /// First Finish refusal latched for this lane: a pre-machine error from
    /// the lane wrapper, or a driver-noted terminal refusal. The machine
    /// holds its own latch; the lane query reports either.
    joint_finish_failure: Option<SemanticRefusal>,
    /// The lane's stop certification: Quiesced only when a finish
    /// proved its own drain (Q observed, discovery drained to Q,
    /// the retained original sealed and delivered at Q, producers
    /// frozen). Lane-level, not session-level: the joint finish
    /// completes the lane, and substituted lanes prove the same
    /// drain without a live Session.
    stop_state: StopState,
    /// Coverage loss declared by an at-Q tick during this lane's Finish.
    /// Kept across retries and later healthy quanta through certification.
    finish_window_loss: bool,
    /// True only beside a Quiesced stop with no declared finish-window loss.
    final_drain: bool,
    /// Set by the I2 abandon: the lane finished without a published
    /// Finish and stays retained for process exit. Wound-down and take
    /// refuse forever; the Session never begins owned detach.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    exit_retained: bool,
    /// Set by the wound-down poll that first reports drained
    /// (§8.3): the recorded wound-down the take requires. Never
    /// cleared; abandon exit-retains past it and refuses anyway.
    wound_down_complete: bool,
    /// The stop-path owner already named this lane's latched
    /// coverage cause on stderr. Armed only by an actual emission
    /// (never by an unlatched read), so every stop-path end can call
    /// the owner and the line still prints exactly once. Never
    /// cleared; the cause itself is first-wins, so a named latch
    /// never needs a second line.
    coverage_named: bool,
    /// The lane shell's first-wins copy of the capture's latched
    /// coverage cause, synced at every H0 entry's close (see
    /// [`Self::sync_coverage_cell`]). The shell outlives the
    /// capture: takes hand the live Session away, the reap
    /// consumes the lane, and substituted test I/O drops with
    /// the take — but the cell stays, so the stop-path owner
    /// reads the cause from here, never from a carrier a take
    /// may already have destroyed. Never cleared.
    coverage_cell: Option<CoverageFailureCause>,
    /// When the lane's latest batch was staged for commit: the driver
    /// stamps it on stage and clears it on publish, bounding the wait
    /// for receipt-free evidence and backing off failed commits.
    staged_at: Option<Instant>,
    /// Calls shed without a route across finalizations (the aggregate
    /// unrouted gap's lifetime total), for the honest stop line.
    disclosed_calls_shed: u64,
    /// Last cumulative EVENTS ring-loss kernel counter read
    /// (EVIDENCE_RING_LOSS); rises disclose.
    events_ring_loss_seen: u64,
    /// Cumulative disclosed EVENTS ring loss; feeds events_lost.
    events_ring_loss: u64,
    /// An EVENTS ring-loss counter read failed: events_lost may
    /// undercount until a later good read restores the exact
    /// cumulative total. Latched, never cleared.
    events_loss_unknown: bool,
    /// The unknown-loss gap was already recorded.
    events_loss_unknown_reported: bool,
    /// Last cumulative length-stash kernel counters read
    /// (insert failures, stash mismatches); rises disclose.
    length_stash_seen: (u64, u64),
    /// Cumulative disclosed length-stash losses; feed the summary.
    length_stash_loss: (u64, u64),
    /// Undisclosed insert-failure rise from the split poll, waiting
    /// for its mismatch half: normal resume and the terminal hold
    /// take it exactly once through
    /// [`Self::take_pending_stash_insert_delta`], so an interrupted
    /// Finish never strands it in a dropped machine phase.
    pending_stash_insert_delta: Option<u64>,
    /// A length-stash counter read failed: the summary may
    /// undercount until a later good read restores the exact
    /// cumulative totals. Latched, never cleared.
    length_loss_unknown: bool,
    /// The unknown-loss gap was already recorded.
    length_loss_unknown_reported: bool,
    /// The most recent lane tick's collection stopped at its record
    /// quantum with more possibly waiting. The driver reads this
    /// right after a successful tick and commits promptly so the
    /// next service drains again. Never on the batch: the 176 B
    /// batch size is pinned.
    last_collection_saturated: bool,
    /// Route-labeled shed from oversized tick reports (batch construction
    /// refused): counted into the stop line at the drop, disclosed by the
    /// next finalize's unrouted gap. At most one entry per route label.
    oversized_drop_shed: BTreeMap<&'static str, u64>,
    /// Tests-only substituted H0 I/O (see [`LaneTestIo`]): installed
    /// by tests that drive the production finalize path without a
    /// live Session.
    #[cfg(test)]
    test_io: Option<Box<dyn LaneTestIo>>,
    /// Tests-only stop/finish state beside `test_io`, mirroring the
    /// live lane's gate: regular ticks refuse once stopping.
    #[cfg(test)]
    test_gated: bool,
    /// Tests-only pre-machine Finish refusal seam: when set, the lane's
    /// machine wrapper refuses before the machine runs, so the lane flag
    /// path is exercised without a live Session.
    #[cfg(test)]
    inject_pre_machine: bool,
    /// Tests-only lane-shell drop spy: bumped when the shell drops.
    /// Cells proving "the lane is kept" watch this, not the I/O:
    /// a take legitimately releases the substituted I/O (production
    /// drops the live capture the same way) while keeping the shell.
    #[cfg(test)]
    drop_spy: Option<Rc<Cell<usize>>>,
    #[cfg(test)]
    test_finished: bool,
    /// Tests-only retained-frame answer, checked first by
    /// `has_joint_frame` (mirrors `test_finished`).
    #[cfg(test)]
    test_joint_frame: bool,
    /// Tests-only joint-machine answer, checked first by
    /// `has_joint_machine`: substituted lanes carry no live
    /// machine, so the seam marks Joint lanes joint. Independent
    /// of the frame: a drained seal (frame clear) stays joint,
    /// exactly like a live machine past its finish.
    #[cfg(test)]
    test_joint_machine: bool,
    /// Tests-only linked-journal answer for the linked live-discovery
    /// pump: substituted lanes carry no live Session to derive linkage
    /// from, so the seam marks linked lanes linked. Independent of the
    /// machine: the pump requires both (§6.06).
    #[cfg(test)]
    test_joint_linked: bool,
    /// Tests-only scripted pump drain: when set, the substituted pump
    /// arm returns this many records instead of zero, so the driver's
    /// shared-budget spend is observable without a live Session.
    #[cfg(test)]
    scripted_pump_drained: Option<usize>,
    /// Tests-only pump fault: when set, the substituted pump arm
    /// refuses `Unavailable` after touching the owner seam, mirroring
    /// a live transport fault that sets the sticky capture status.
    #[cfg(test)]
    scripted_pump_fault: bool,
    /// Tests-only pump work log: every linked pump call records its
    /// `work` here, including zero-work calls that service nothing.
    #[cfg(test)]
    pump_work_seen: Vec<usize>,
    /// Tests-only machine budget log: the driver-hook machine service
    /// records the shared budget's remaining actions at entry.
    #[cfg(test)]
    service_budget_seen: Vec<usize>,
    /// Tests-only hook order log: the pump records `"pump"` and the
    /// driver-hook machine service records `"machine"`, pinning the
    /// R1 pump-first order.
    #[cfg(test)]
    hook_order: Vec<&'static str>,
    /// Tests-only scripted machine spend: when set, the driver-hook
    /// machine service spends this many shared-budget actions instead
    /// of running a live machine, so budget sharing is observable
    /// without privilege. A huge value spends all that remains.
    #[cfg(test)]
    scripted_service_spend: Option<usize>,
    /// Tests-only scripted machine outcome: when set, the driver-hook
    /// machine service answers it instead of running a live machine.
    #[cfg(test)]
    scripted_service_outcome: Option<Result<JointServiceProgress, SemanticRefusal>>,
    /// Tests-only scripted Joint-machine init outcome: when set,
    /// `initialize_joint` answers it without a live Session, so
    /// the driver's D5 wiring runs unprivileged. A scripted Ok
    /// marks the lane Joint, exactly as a live machine would.
    #[cfg(test)]
    scripted_joint_init: Option<Result<(), SemanticRefusal>>,
    /// Tests-only count of `initialize_joint` calls.
    #[cfg(test)]
    joint_init_calls: usize,
    /// Tests-only scripted Joint-commit begin outcome: when set,
    /// `begin_joint_commit` answers it without a live machine, so
    /// the driver's begin-once wiring runs unprivileged.
    #[cfg(test)]
    scripted_joint_begin: Option<Result<(), JointCommitRefusal>>,
    /// Tests-only scripted running re-arm answer, taken once: the
    /// driver's re-arm wiring runs without a live machine.
    #[cfg(test)]
    scripted_joint_rearm: Option<Option<bool>>,
    /// Tests-only posed latched phase: the stop gap's phase naming
    /// runs without a live machine.
    #[cfg(test)]
    scripted_latched_phase: Option<Option<&'static str>>,
    /// Tests-only posed re-arm count: the stop gap's re-arm naming
    /// runs without a live machine.
    #[cfg(test)]
    scripted_running_rearms: Option<u32>,
    /// Tests-only posed re-arm refusal: the stop gap's refusal
    /// naming runs without a live machine.
    #[cfg(test)]
    scripted_rearm_refusal: Option<Option<RunningRearmRefusal>>,
    /// Tests-only posed retained-decoder total: the release
    /// snapshot and tail fallback run without a live drain.
    #[cfg(test)]
    scripted_decoder_malformed: Option<Option<u64>>,
    /// Tests-only count of `begin_joint_commit` calls.
    #[cfg(test)]
    joint_commit_begin_calls: usize,
    /// Tests-only count of `service_joint` calls.
    #[cfg(test)]
    joint_service_calls: usize,
    /// Tests-only scripted Joint-commit poll outcome: when set, each
    /// poll answers it without a live machine. Sticky (an infinite
    /// Pending stands in for an unbounded wedge); tests clear it
    /// explicitly. A scripted error never latches: the driver's
    /// conversion owns the verdict.
    #[cfg(test)]
    scripted_commit_poll: Option<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Joint-commit poll sequence: when non-empty,
    /// each poll pops its head without a live machine, ahead of the
    /// sticky `scripted_commit_poll`. Multi-step commit tests script
    /// Pending-then-Published here.
    #[cfg(test)]
    scripted_commit_poll_queue: std::collections::VecDeque<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Finish begin outcome: when set, the begin
    /// answers it without a live machine, so the driver's begin-Ok
    /// arm runs unprivileged. Sticky; tests clear it explicitly.
    #[cfg(test)]
    scripted_finish_begin: Option<Result<(), SemanticRefusal>>,
    /// Tests-only scripted Finish poll outcome: when set, each poll
    /// answers it without a live machine. Pending stays sticky
    /// across ticks; a Published answer moves the driver on.
    #[cfg(test)]
    scripted_finish_poll: Option<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only scripted Finish poll sequence: when non-empty,
    /// each poll pops its head without a live machine, ahead of the
    /// sticky `scripted_finish_poll`. Multi-step finish tests script
    /// Pending-then-Published here.
    #[cfg(test)]
    scripted_finish_poll_queue: std::collections::VecDeque<
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
    >,
    /// Tests-only count of `poll_joint_finish` calls: contract 5a
    /// pins zero polls past Published.
    #[cfg(test)]
    finish_poll_calls: usize,
    /// Tests-only live-derived lifetime counts for the honest stop
    /// disclosure: substituted lanes carry no live Session, so the
    /// stop readers below would report zeros without this. Shed
    /// stays lane-level and real (`note_shed_calls`).
    #[cfg(test)]
    scripted_stop_counts: Option<ScriptedStopCounts>,
    /// Tests-only posed router tally of retry arms refused at the
    /// cap: substituted lanes carry no live capture, so the stop
    /// drain would read zero without this.
    #[cfg(test)]
    scripted_retry_unarmed: u64,
    /// Tests-only mirror of the live lane's admission-deferral
    /// counters: substituted lanes count refresh reports through the
    /// same counting entry into these, so the counting-site wiring
    /// is observable without a live Session.
    #[cfg(test)]
    test_admission_refusals: AdmissionRefusalLedger,
    #[cfg(test)]
    test_scan_refusals: u64,
    #[cfg(test)]
    test_refusal_counts: [u64; 12],
    /// The last wound-down poll's detach error text, if it failed:
    /// the legacy cleanup gap carries it instead of the mapped
    /// refusal code. Fresh each poll.
    wound_down_error: Option<String>,
    #[cfg(test)]
    recorded_gaps: Vec<PhysicalSemanticGap>,
    #[cfg(test)]
    scripted_barrier: Option<u64>,
    #[cfg(test)]
    fail_next_cut: bool,
    /// The conversion barrier the finalizer last carried into queued
    /// calls (the cut floor plus this batch's own negatives): tests
    /// assert the fence queued calls met without forging H0 outcomes.
    #[cfg(test)]
    last_conversion_barrier: Option<u64>,
    /// Tests-only reseed wiring log: every image the Joint machine
    /// sent for reseed re-arm, in order, including on a shell lane
    /// (which re-arms nothing). The machine twin asserts the drain
    /// wiring without forging a live capture.
    #[cfg(test)]
    reseed_rearm_calls: Vec<ImageIdentity>,
}

/// The live lane: the owned Detailed `Session` (the sole retained EVENTS
/// cursor, maps and links), its H0 `SemanticCapture` driver, the sealed
/// attachment receipt, and the terminal ownership state. Counts only;
/// no record contents ever leave the H0 path.
pub(crate) struct LiveLane {
    session: Session,
    capture: SemanticCapture,
    attached: AttachedSemanticSet,
    gated: bool,
    finished: bool,
    ticks: u64,
    scan_refusals: u64,
    /// CALL records drained across ticks and the terminal drain.
    collected_calls: u64,
    /// Per-reason scan refusals behind [`Self::scan_refusals`].
    refusal_counts: [u64; 12],
    /// Unsettled admission-deferral refusals behind the totals: a
    /// later minted receipt settles its endpoint's share.
    admission_refusals: AdmissionRefusalLedger,
    continuity_cuts: u64,
    unrouted_returns: u64,
    drained_batches: u64,
    semantic_loss: bool,
    /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
    /// oversized tick reports dropped at batch construction.
    /// Saturating; instrumentation only, never authority.
    oversized_birth_shed: u64,
    stashed_refresh: RefreshReceiptStash,
    /// Lazy, paid from the canonical registry pool at the initial Joint
    /// service. The ordinary driver does not select it in this slice.
    joint_machine: Option<joint::LiveJointMachine>,
}

impl std::fmt::Debug for LiveLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLane")
            .field("attached", &self.attached)
            .field("gated", &self.gated)
            .field("finished", &self.finished)
            .field("ticks", &self.ticks)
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
        if let Some(spy) = &self.drop_spy {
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
