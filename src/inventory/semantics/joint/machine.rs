//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Inactive, single-owner service of the actual collected Joint pipeline.
//! This module retains originals and scheduling positions; all authority stays
//! in Capture, prepared admissions, the canonical ledger and the real frame.

use super::{JointCommitIo, RetainedJointBirths};
use crate::attach::{BirthObservationRefusal, CollectedFinishQ, SessionDrainProducers};
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::caller_registry::instance_input::AdmittedInstanceCall;
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::semantics::CompletedJointFinish;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::engine::inventory_coordinator::semantics::UnauditedH3Take;
use crate::discovery::engine::inventory_coordinator::{
    BatchReceipt, InventoryCoordinator, JointCommitProgress,
};
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::instances::{InstanceId, MAX_INSTANCES, MAX_PENDING};
use crate::events::{DiscoveryDomain, DispatchPoll};
#[cfg(test)]
use crate::inventory_semantics::FinishSite;
use crate::inventory_semantics::{
    AttachmentSite, AttestedSemanticLane, JOINT_FINISH_NO_PROGRESS_LIMIT,
    JOINT_FINISH_STORAGE_RETRIES, LaneDrainOutcome, LaneNegative, MAX_LANE_NEGATIVES,
    SemanticBatch, SemanticRefusal, finish_grant_admissible,
};
use crate::semantic_capture::{
    CommittedAbsenceBirth, CurrentPartitionReceipt, H0BirthCandidate, InvalidationScope,
    ReloadNotExcludedReport, RetainedBirthWitness, TickOutcome, TickReport,
    union_reload_disclosures,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use crate::semantics_objects::journal::joint_audit::DisposedJointQuantum;
use crate::semantics_objects::journal::joint_audit::IngestedJointQuantum;
use crate::semantics_objects::journal::joint_driver::{
    CollectedLedgerBinding, IngestedRaw, RawDisposeReason, RawDisposition, RawJointQuantum,
    RawQuantumIdentity, RawQuantumRefusal,
};
use crate::semantics_objects::journal::{
    ConsumptionOrdinal, EndpointClass, FaultEpoch, FaultReadError, JournalAdapter,
    JournalDomainProof, SessionClosureGrant, SessionDrainGrant,
};
use p11scope_ebpf_common::event_type;
use std::time::{Duration, Instant};

#[path = "machine/rearm_policy.rs"]
mod rearm_policy;
pub(crate) use rearm_policy::*;
#[path = "machine/machine_io.rs"]
mod machine_io;
pub(crate) use machine_io::*;
#[path = "machine/collected_reports.rs"]
mod collected_reports;
use collected_reports::*;
#[path = "machine/overload.rs"]
mod overload;
pub(crate) use overload::*;
#[path = "machine/advance.rs"]
mod advance;
#[path = "machine/finish_stop_advance.rs"]
mod finish_stop_advance;
#[path = "machine/machine_finish.rs"]
mod machine_finish;
#[path = "machine/machine_pending_q.rs"]
mod machine_pending_q;
#[path = "machine/machine_rearm.rs"]
mod machine_rearm;
#[path = "machine/machine_service.rs"]
mod machine_service;
#[path = "machine/machine_setup.rs"]
mod machine_setup;
#[path = "machine/machine_test_poses.rs"]
mod machine_test_poses;
#[path = "machine/machine_test_views.rs"]
mod machine_test_views;
#[path = "machine/session_io.rs"]
mod session_io;
pub(in crate::inventory_semantics::joint) use session_io::*;
#[path = "machine/lane_joint.rs"]
mod lane_joint;

/// Scheduling state over the original owner, not an alternate capture/model.
pub(crate) struct LiveJointMachine {
    producers: SessionDrainProducers,
    ledger: Option<CollectedLedgerBinding>,
    phase: Option<Phase>,
    state: RunState,
    /// Whether the standing latch came from stepping the retained
    /// phase through an advance wrapper (finish or running). Only then
    /// does the phase name the refusal for the terminal fold's overload
    /// cause: early and structural latches (discovery reads, finish
    /// gates, missing phases) leave the predating phase behind, which
    /// must never type the refusal. Set only at the two advance
    /// wrappers; every other latch fires where no latch stands, so it
    /// inherits the clear value from init or the re-arm (the only
    /// unlatch). PendingQ resolve/merge latches step their phase too,
    /// but PendingQ never arms an overload cause, so they leave this
    /// clear; any future PendingQ cause must set it there.
    latched_at_step: bool,
    grant: Option<SessionDrainGrant>,
    /// Staging diagnosis. Set only on the cold refusal path; a
    /// refused machine retains Staging, so no later success can make
    /// it stale. Read by tests only.
    #[cfg_attr(not(test), allow(dead_code))]
    staging_detail: Option<StagingDetail>,
    births: RetainedJointBirths,
    // Index-only idle selection; no copied image/candidate table. Every
    // inspected pair/query spends an action before collection can begin.
    absence_binding: usize,
    absence_after: Option<PinnedObjectId>,
    absence_entry: usize,
    /// Whether the Idle absence scan completed within this Idle episode.
    /// Set when the scan exhausts its bindings; cleared whenever a poll
    /// advances a non-Idle phase, on re-arm, when pre-advance staging
    /// or discovery acts (conservative: new inputs may need a scan),
    /// and when the admission revision or required-target count moves
    /// between Idle polls (a direct binder can admit without staging
    /// EVENTS or entering a non-Idle phase). While set, Idle skips the
    /// scan and runs the void every poll, instead of re-scanning
    /// already-dispatched bindings/targets/entries every cycle (each
    /// re-scan costs polls but dispatches nothing new). Never authority.
    absence_done: bool,
    /// Sampled absence-scan inputs from the last Idle poll: the
    /// coordinator's admission revision plus the lane's required-target
    /// count. Compared at every Idle poll; any move invalidates the
    /// completed flag and restarts a partial scan from scratch, so a
    /// caller admitted between polls is examined before collection.
    /// Never authority.
    absence_revision: u64,
    absence_required: usize,
    /// Consecutive running Idle ticks that yielded on an ingest-break
    /// void the semantic pool could not pay for (reset when one applies).
    unpaid_void_yields: u32,
    demand: Option<Demand>,
    prepared_base: u64,
    /// Diagnostic close-reason counts for pre-grant linked quanta
    /// (F4). Read by tests and the debug taint line.
    #[cfg_attr(not(any(test, debug_assertions)), allow(dead_code))]
    pregrant_close_counts: PregrantCloseCounts,
    // A request-attempt latch only; it proves no Q, Stop or publication.
    // Its inline bytes are included in the existing size_of::<Self>() lease.
    finish: Option<FinishControl>,
    finish_original: Option<RawQuantumIdentity>,
    finish_disposed: Option<DisposedJointQuantum>,
    finish_completed: Option<CompletedJointFinish>,
    finish_receipt: Option<BatchReceipt>,
    /// Retryable `ProviderStorage` refusals seen inside this Finish. Never
    /// reset: retryable refusals occur only in the Finish tail, so the cap
    /// bounds the tail. The 100th latches the disposition.
    finish_storage_retries: u16,
    /// Consecutive no-progress Audited polls inside this Finish: a
    /// diagnostic count for the gap text and the recorded trip. Any
    /// spending, publication or running visit resets it; the
    /// wall-time bound (not the count) trips the refusal.
    finish_no_progress_polls: u32,
    /// Wall-clock start of the current consecutive no-progress Audited
    /// stall, if any. Shared by the finish and running bounds: any
    /// spending or publication clears it, and a mode flip restarts
    /// it; the wall-time bound trips when the stall reaches it.
    finish_no_progress_since: Option<Instant>,
    /// The recorded Audited no-progress trip, if the wall-time bound
    /// fired. Set once per Finish, never cleared: the trip latches the
    /// disposition and the lane is held past it.
    finish_no_progress_trip: Option<FinishNoProgressTrip>,
    /// Consecutive no-progress Audited polls on the running commit
    /// path: a diagnostic count for the gap text and the recorded
    /// trip. Any spending, publication or finish visit resets it;
    /// the wall-time bound (not the count) trips the refusal.
    audit_no_progress_polls: u32,
    /// The recorded running-commit Audited no-progress trip, if the
    /// wall-time bound fired. Set once per demand, never cleared:
    /// the trip latches the disposition and the lane is held past it.
    audit_no_progress_trip: Option<FinishNoProgressTrip>,
    /// The last completed watchdog barrier decision for the stalled
    /// frame, if its scan finished: reused while the same frame and
    /// frontier stand, so a scan that consumed its whole reserve
    /// still leaves the next tick's reserve to the park.
    watchdog_barrier_decision: Option<WatchdogBarrierDecision>,
    /// Skip the absence scan on the next Idle visit only: a sliced
    /// recovery that just completed continues its pre-void visit
    /// (void check, then collection on the honest remainder)
    /// instead of restarting the scan. Taken at Idle entry.
    skip_absence_once: bool,
    /// Set when the running service latched an audit-step refusal (at
    /// Auditing, or at Audited with its retained frame) the exit
    /// abandon can dispose in full; cleared by the re-arm. Every other
    /// latch leaves it false.
    rearm_eligible: bool,
    /// Running quanta abandoned and re-armed past in this run: the
    /// stop gap's count. The rate window bounds, not this total.
    running_rearms: u32,
    /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
    /// collected batches refused at the accumulator merge. Saturating;
    /// instrumentation only, never authority.
    birth_merge_refused: u64,
    /// Stamps of the re-arms inside the current [`RUNNING_REARM_WINDOW`],
    /// in boot-clock nanoseconds: a fixed ring, so the window costs no
    /// heap past the machine's own pool reservation. `None` slots are
    /// free or expired.
    rearm_window: [Option<u64>; RUNNING_REARM_LIMIT as usize],
    /// Posed boot clock for the running re-arm window (tests only):
    /// `Some(Some(t))` poses instant `t`, `Some(None)` poses a failed
    /// read; unposed, production reads the boot clock.
    #[cfg(test)]
    posed_rearm_now: Option<Option<u64>>,
    /// Why the last attempted running re-arm was refused, for the
    /// stop gap. A success clears it; a call with no latched
    /// disposition attempts nothing and leaves it alone.
    rearm_refusal: Option<RunningRearmRefusal>,
    /// The audit step's internal preflight refusal code, if the
    /// latched refusal came from the audit itself refusing before it
    /// ran (`Resource`, `H3Undisposed`, ...). Retained for the
    /// verbose-only diagnostic line, so a soak can tell a full pool
    /// from an undisposed slot; never a captured field and never in
    /// the default output. Set only on the audit-refused path; a
    /// later audit success or re-arm clears it, so no later stop can
    /// show a stale code.
    audit_refusal: Option<&'static str>,
    /// Which audit conjunct disagreed with a mark when the latched
    /// refusal is the subject check (`DispositionMismatch`): the
    /// first failing check's frozen label (`ledger`, `claim`,
    /// `origin_frontier`, ...), re-read at the refused quantum's
    /// frontier. `None` for every other code. Cleared with
    /// [`Self::audit_refusal`]; diagnostic only, never in reports.
    audit_refusal_detail: Option<&'static str>,
    #[cfg(test)]
    refuse_finish_q_merge_once: bool,
    #[cfg(test)]
    refuse_pending_q_merge_once: bool,
    // Armed one-shot fault for the latch tests (read at each site).
    #[cfg(test)]
    inject: Option<FinishSite>,
    // Posed Audited stall for the no-progress twin: the arm skips its
    // commit, spends nothing and stays Audited, the same observable as
    // a live no-progress poll. Production never sets this.
    #[cfg(test)]
    pose_no_progress_poll: bool,
    // Posed pre-grant extension timeout for the bound twin: the
    // Collecting arm closes as if the wall-time bound expired, without
    // waiting it out. Production never sets this.
    #[cfg(test)]
    pose_pregrant_close_timeout: bool,
    // All original phase buffers and birth leases drop before inline storage.
    _storage: ResourceLease,
}

#[cfg(test)]
thread_local! {
    static FINISH_Q_ADDR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct ActualFault<'a>(&'a dyn FaultEpoch);
impl FaultEpoch for ActualFault<'_> {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        self.0.fault_epoch()
    }
}

fn native_for_phase<I: JointMachineIo, R>(
    io: &mut I,
    lane: &mut AttestedSemanticLane,
    births: &RetainedJointBirths,
    q: Option<&CollectedFinishQ>,
    inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
) -> Result<R, SemanticRefusal> {
    match q {
        Some(q) => io.with_native_at_q(lane, births, q, inspect),
        None => io.with_native(lane, births, inspect),
    }
}

enum Step {
    Continue,
    Yield,
    Published,
}

#[cfg(test)]
#[path = "machine/binding_reservation_tests.rs"]
mod binding_reservation_tests;
