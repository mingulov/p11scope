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

/// Reborrow an acquisition handle for one more call.
fn reborrow_acquisition<'a, 'b: 'a>(
    acquisition: &'a mut Option<&'b mut (dyn ImageAcquisition + 'b)>,
) -> Option<&'a mut (dyn ImageAcquisition + 'a)> {
    match acquisition {
        Some(handle) => Some(&mut **handle),
        None => None,
    }
}

/// Consecutive running Idle ticks an unpaid ingest-break void may yield
/// before it takes the named disposition path.
pub(crate) const MAX_UNPAID_VOID_YIELDS: u32 = 64;

/// Running quanta one lane may abandon and re-arm past per rolling
/// [`RUNNING_REARM_WINDOW`]. Each re-arm disposes one refused quantum
/// through the named exit abandon; past the bound the latch stands
/// and the lane is held, named. A rate, not a run total: a long run
/// with sparse interruptions never stops for its age, while a dense
/// storm (back-to-back re-arms) still stops. Sized from the heavy
/// soaks: the stopping runs re-armed about 4 times per minute (32
/// over eight minutes), so the window admits that pace. The bound
/// stops a lane interrupted more than 16 times a minute (those
/// re-arms landing inside one 2-minute window); a slower lane, even
/// one refusing every pass, may keep re-arming — the work stays
/// bounded and each continuation is counted and named.
pub(crate) const RUNNING_REARM_LIMIT: u32 = 32;
/// Rolling window of the running re-arm bound: at most
/// [`RUNNING_REARM_LIMIT`] re-arms per window, measured on the
/// suspend-tolerant boot clock, so "in the last 2 minutes" stays
/// true in wall time across a suspend.
pub(crate) const RUNNING_REARM_WINDOW: Duration = Duration::from_secs(120);
/// Gap subject of one abandoned running quantum the lane continued past.
pub(crate) const RUNNING_REARM_SUBJECT: &str = "semantic quantum abandoned; lane continues";

/// Why one running re-arm was refused, recorded on the machine at
/// the refusal: the stop gap names the cause instead of a bare
/// phase label, so the next soak confirms or redirects the
/// hypothesis. A re-arm never attempted (no latched disposition)
/// records nothing; a success clears the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunningRearmRefusal {
    /// Defensive: the re-arm flag is already spent, yet the
    /// current latch has the admittable shape. The refusal came
    /// from outside the audited pass: the unlinked discovery reader
    /// stops the lane without an eligibility check, so it can latch
    /// at the audit step (Auditing, or Audited with the frame held).
    /// This names that outside refusal.
    Consumed,
    /// The latched refusal is permanent, not the transient
    /// `Unavailable` a re-arm admits.
    NotTransient,
    /// A Finish (or its original) is already underway.
    FinishActive,
    /// A finish no-progress trip already stands. A running audit trip
    /// never refuses: it re-arms past the stuck frame (owner
    /// partial-not-stop), abandoning that frame's stuck session with
    /// counted named gaps while healthy sessions continue exact.
    WatchdogTripped,
    /// The Audited phase kept no frame to abandon.
    FrameMissing,
    /// The latch sits at a phase the abandon cannot dispose in
    /// full: only a refusal at the audit step (Auditing or Audited)
    /// or while staging (Staging, whose ingested quantum and
    /// prepared batch dispose exactly like the audit step's)
    /// re-arms.
    WrongPhase,
    /// The re-arm rate bound is spent. The stop gap renders
    /// this as the count sentence, not [`Self::describe`].
    BoundSpent,
    /// The boot-clock read the rate window needs failed: without
    /// a stamp the window cannot bound, so the lane stops, named
    /// for the clock rather than the spent bound.
    ClockUnread,
    /// The lane is no longer live: not live, finished,
    /// exit-retained, or its domain moved.
    LaneNotLive,
    /// The next collect cannot re-sync: a stopped adapter, or a
    /// spent frontier on a linked lane.
    CannotResync,
    /// The abandon left the unfinished publication standing.
    PublicationPending,
    /// The untaken H3 disposition at the audit step is bound to
    /// another producer pair: the slot is stuck, so the re-arm stops
    /// instead of continuing past custody it cannot take.
    H3SlotHeld,
}

impl RunningRearmRefusal {
    /// The plain user-facing clause the stop gap renders after
    /// "the lane could not continue".
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Consumed => "the refusal came from outside the audited pass",
            Self::NotTransient => "the refusal was permanent, not transient",
            Self::FinishActive => "the lane was already finishing",
            Self::WatchdogTripped => "a no-progress trip was already standing",
            Self::FrameMissing => "the audited pass had nothing left to abandon",
            Self::WrongPhase => "only a refusal at the audit or staging step can be continued past",
            Self::BoundSpent => "the interruption limit was already spent",
            Self::ClockUnread => "the clock could not be read",
            Self::LaneNotLive => "the lane was no longer live",
            Self::CannotResync => "the journal stream could not re-sync",
            Self::PublicationPending => "the unfinished pass was still standing after the abandon",
            Self::H3SlotHeld => {
                "the interrupted work was still held for another part of the capture"
            }
        }
    }
}

/// Total wire rows one pre-grant quantum may attempt. This doubles as
/// the collection's allocation limit (the quantum reserves exactly
/// this many row slots and refuses allocator over-reservation), so a
/// raise must stay allocation-exact for all three row Vecs or every
/// collection refuses. At 4,096 it coincides with the BEGIN table
/// (MAX_UNSETTLED_STAGED): a quantum's setup row consumes the wire
/// budget first, so the wire bound closes a full quantum before the
/// table fills. An engineering limit: it may be raised, never lowered.
const RAW_CAPACITY: usize = 4_096;
// Wall-time bound on a pre-grant linked quantum's extension: at most
// this long from the quantum's first poll. An engineering limit: it
// may be raised, never lowered.
pub(crate) const PREGRANT_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Inputs to the pre-grant extension decision: the Collecting arm
/// precomputes each scheduling fact, and [`should_extend`] conjoins
/// them purely so unit tests pin every bound exactly.
#[derive(Clone, Copy)]
struct PregrantExtendInputs {
    /// No grant minted yet: the quantum is still pre-grant.
    pre_grant: bool,
    /// The lane's producers carry a journal feed.
    journal_linked: bool,
    /// Collection failed: a failed quantum never extends.
    failed: bool,
    /// Stop, request or Q: a request always closes.
    requested: bool,
    /// Total wire rows attempted by this quantum.
    attempted: usize,
    /// Pending H0 records held by this quantum.
    pending_h0: usize,
    /// The BEGIN table is full, or a record already refused.
    begin_table_full_or_refused: bool,
    /// An in-flight journaled START, or only count-only setup calls.
    hold_open: bool,
    /// The wall-time bound expired (or was never stamped).
    timed_out: bool,
}

/// Pure pre-grant close decision (R1): a pre-grant quantum on a linked
/// lane stays open while a journaled affecting START is in flight or
/// only count-only setup calls are present — within the wire
/// (RAW_CAPACITY), H0 (MAX_PENDING), BEGIN-table and wall-time bounds,
/// and never past a failed collection, a request, or Q.
fn should_extend(inputs: PregrantExtendInputs) -> bool {
    inputs.pre_grant
        && inputs.journal_linked
        && !inputs.failed
        && !inputs.requested
        && inputs.attempted < RAW_CAPACITY
        && inputs.pending_h0 < MAX_PENDING
        && !inputs.begin_table_full_or_refused
        && inputs.hold_open
        && !inputs.timed_out
}

/// Why one pre-grant linked quantum declined extension: the first
/// failing [`should_extend`] conjunct. Diagnostic only (F4); the R2
/// decision reads these counts instead of inferring the trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PregrantCloseReason {
    /// The wall-time bound expired.
    Timeout,
    /// The wire-capacity bound filled.
    RawCapacity,
    /// The H0 pending bound filled.
    MaxPending,
    /// A finish Q stood in front of the quantum.
    Q,
    /// A stop or publication request stood in front of it.
    Request,
    /// The collection failed audit (malformed, discarded, counter or
    /// fault): the quantum lost custody of a clean stream.
    Custody,
    /// The BEGIN table filled, or a record already refused.
    BeginTable,
    /// No hold stood: the END arrived or nothing journaled was open.
    NoHold,
}

/// Diagnostic close-reason counts for pre-grant linked quanta.
/// Increments are the only production effect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PregrantCloseCounts {
    pub(crate) timeout: u64,
    pub(crate) raw_capacity: u64,
    pub(crate) max_pending: u64,
    pub(crate) q: u64,
    pub(crate) request: u64,
    pub(crate) custody: u64,
    pub(crate) begin_table: u64,
    pub(crate) no_hold: u64,
}

/// The first failing [`should_extend`] conjunct for a pre-grant
/// linked quantum that declined extension, `None` when it would
/// extend. Callers gate on pre-grant + linked; `q_present` splits a
/// request into Q vs demand.
fn pregrant_close_reason(
    inputs: PregrantExtendInputs,
    q_present: bool,
) -> Option<PregrantCloseReason> {
    if should_extend(inputs) {
        return None;
    }
    Some(if inputs.failed {
        PregrantCloseReason::Custody
    } else if inputs.requested {
        if q_present {
            PregrantCloseReason::Q
        } else {
            PregrantCloseReason::Request
        }
    } else if inputs.attempted >= RAW_CAPACITY {
        PregrantCloseReason::RawCapacity
    } else if inputs.pending_h0 >= MAX_PENDING {
        PregrantCloseReason::MaxPending
    } else if inputs.begin_table_full_or_refused {
        PregrantCloseReason::BeginTable
    } else if !inputs.hold_open {
        PregrantCloseReason::NoHold
    } else {
        debug_assert!(inputs.timed_out, "a declined extension names its cause");
        PregrantCloseReason::Timeout
    })
}
// The actual shared binder selects at most four caller/provider pairs. Its
// no-call receipts join the same original H0 report, never a second stage.
const REFRESHES_PER_BIND: usize = 4;
// Consecutive true no-job stalls before the guard expires the stuck
// waiters as unobserved and publishes with the joined outcomes kept.
// A pass counts only when it appends no outcome or receipt AND attempts
// no scan for an awaited key AND no job for an awaited key has a future
// deadline AND no retained hold is inside its horizon. Refused-scan
// passes never count: a scan attempted (even if refused), a future
// deadline, a hold inside its horizon, or any appended outcome or
// receipt resets the count, so honest slow drains and deadline waits
// can never trip it.
const H0_NO_PROGRESS_BOUND: u32 = 16;

// Wall-time bound on a consecutive no-progress Audited stall inside one
// Joint Finish: polls that spend no budget action and publish nothing.
// The stall clock starts at the first consecutive stall; any spending,
// publication or non-finish visit resets it, and reaching the bound
// records a named gap and refuses, so a wedged finish ends finitely
// through the disposition hold instead of polling Pending forever.
// Calibrated to the retained 600-poll horizon: the retained stop wait
// paces every poll to 10 ms, so 600 polls is about 6 s there. Unlike a
// poll count, the wall-time horizon is the same on the retained wait
// and the promotion-winding tick path (whose unpaced polls would
// otherwise trip the same count far sooner). Matches the cells'
// established wedge threshold; legitimate stalls are handfuls of polls
// over milliseconds.
pub(crate) const JOINT_FINISH_NO_PROGRESS_TIMEOUT: Duration =
    Duration::from_millis(10 * (JOINT_FINISH_NO_PROGRESS_LIMIT as u64));

// Wall-time backstop for the driver's Joint Finish settle loop: twice
// the machine's Audited no-progress timeout plus a margin, so a
// consecutively stalled finish always trips the machine's correctly
// named bound first (the next settle step then abandons via the latch)
// and the settle bound only fires on finishes that keep making
// progress yet never complete. The settle measures total time, never
// progress, so its gap is worded as total time with its own cause.
pub(crate) const JOINT_FINISH_SETTLE_TIMEOUT: Duration =
    Duration::from_millis(10 * (JOINT_FINISH_NO_PROGRESS_LIMIT as u64) * 2 + 1000);

#[cfg(test)]
thread_local! {
    static SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Make this thread's publishing scripted finish polls complete a
/// posed coordinator publication (test only).
#[cfg(test)]
pub(crate) fn scripted_finish_completes_posed_for_test(on: bool) {
    SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST.with(|cell| cell.set(on));
}

/// Named saturation gap: staging stopped at the queue bounds with the
/// ring still holding records. The ring keeps the rest and kernel ring
/// loss counts any overflow; the repeats count how many services
/// observed saturation. Recorded by the service step.
pub(crate) const EVENTS_STAGE_SATURATED_SUBJECT: &str = "joint events staging saturated";
/// Named saturation gap, reason half of [`EVENTS_STAGE_SATURATED_SUBJECT`].
pub(crate) const EVENTS_STAGE_SATURATED_REASON: &str = "the staged events queue is full while the kernel ring still holds records; the ring keeps the rest and kernel ring loss counts any overflow";

pub(crate) struct JointWorkBudget {
    pub(crate) remaining_actions: usize,
    pub(crate) deadline: Instant,
}
impl JointWorkBudget {
    fn available(&self) -> bool {
        self.remaining_actions != 0 && Instant::now() < self.deadline
    }
    fn spend(&mut self, actions: usize) {
        self.remaining_actions = self.remaining_actions.saturating_sub(actions);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum JointServiceMode {
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointServiceProgress {
    Pending,
    Published,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointCommitRefusal {
    NotInitialized,
    OutstandingRequest,
    DispositionRequired,
}

/// The real Session implementation below and the genuine H0 fixture replace
/// only native/cursor leaves. No method supplies a prepared call, H3, audit,
/// seal, receipt or publication-completion word.
pub(crate) trait JointMachineIo {
    fn producers(&self) -> &SessionDrainProducers;
    /// Running S1-only service uses the same retained Session cursor. Linked
    /// Joint keeps its publication-bearing DISCOVERY for its existing owner.
    fn service_unlinked_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _work: usize,
        _deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// The Session override admits the live Finish request against the
    /// owning lane; the default refuses. A test may forward only the
    /// existing immediate admission gate.
    #[allow(dead_code)] // Default refuses; the Session override serves the live Finish.
    fn request_finish_stop(
        &mut self,
        _lane: &mut AttestedSemanticLane,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    #[allow(dead_code)] // Default observes no Q; the Session override serves the live Finish.
    fn observe_finish_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _grant: Option<&SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>, SemanticRefusal> {
        Ok(None)
    }
    #[allow(dead_code)] // No terminal native-owner bridge is active yet.
    fn finish_discovery_domain(&self) -> Result<&DiscoveryDomain, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    #[allow(dead_code)] // The inert port never allocates or polls a Raw.
    fn collect_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _adapter: &mut JournalAdapter,
        _reserve: &SemanticResourceReserver,
        _q: &CollectedFinishQ,
        _capacity: usize,
        _work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        Err(RawQuantumRefusal::DispositionMismatch)
    }
    #[allow(dead_code)] // The inert port never advances the original cursor.
    fn continue_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
        _adapter: &mut JournalAdapter,
        _q: &CollectedFinishQ,
        _work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        Err(RawQuantumRefusal::DispositionMismatch)
    }
    #[allow(dead_code)] // Bounded real Engine service is not implemented yet.
    fn service_finish_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _coordinator: &mut InventoryCoordinator<OsProcessSource>,
        _q: &CollectedFinishQ,
        _work: usize,
    ) -> Result<LaneDrainOutcome, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Whether the last discovery service call progressed the Engine
    /// without moving records. The discovery loop yields only after 64
    /// consecutive credits without progress, so graph work is not capped
    /// by the record count.
    #[allow(dead_code)] // Observed once the discovery loop spends graph credits.
    fn finish_discovery_progressed(
        &self,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> bool {
        coordinator.collected_finish_progressed()
    }
    #[allow(dead_code)] // No Stop output allowance is invented by this scaffold.
    fn finish_h0_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        _raw: &RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
    ) -> Result<usize, SemanticRefusal> {
        Err(SemanticRefusal::ProviderStorage)
    }
    #[allow(dead_code)] // Capture.stop and its report remain inactive.
    fn finish_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _coordinator: &InventoryCoordinator<OsProcessSource>,
        _raw: &mut RawJointQuantum,
        _q: &CollectedFinishQ,
        _report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Terminal forwarding keeps the ordinary gate closed. The actual Session
    /// overrides these leaves with current-Q checks; test I/O still runs its
    /// same real Capture/owner implementation beneath that boundary.
    fn tick_collected_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        _q: &CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected(lane, bindings, raw)
    }

    fn prepare_publication_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        _q: &CollectedFinishQ,
    ) -> anyhow::Result<()> {
        self.prepare_publication(lane, coordinator, raw, changed)
    }

    /// `prepare_publication` with the pass's image-acquisition
    /// handle for the physical preparation inside it. The default
    /// ignores the handle (test I/O prepares handle-less exactly as
    /// before); the Session implementation forwards it.
    fn prepare_publication_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.prepare_publication(lane, coordinator, raw, engine_changed)
    }

    /// `prepare_publication_at_q` with the acquisition handle; same
    /// defaulting rule as `prepare_publication_with_acquisition`.
    fn prepare_publication_at_q_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.prepare_publication_at_q(lane, coordinator, raw, changed, q)
    }

    #[allow(clippy::too_many_arguments)] // Original candidate and actual Q remain separate borrowed authority.
    fn consume_birth_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        candidate: H0BirthCandidate,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        self.consume_birth(lane, candidate, absence, input, binding, proof, adapter)
    }

    fn with_native_at_q<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        _q: &CollectedFinishQ,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.with_native(lane, witnesses, inspect)
    }
    fn collect_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal>;
    fn continue_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal>;
    /// Drain up to `quantum` EVENTS records off the kernel ring into the
    /// lane's bounded userspace staging queue, never past `stop` when a
    /// stop bounds the move. The machine service calls this on every
    /// service, whatever the seal state, so a seal awaiting future input
    /// or a binding never wedges the ring behind it; collection consumes
    /// the queue first. The default stages nothing (existing scripted
    /// drivers keep their direct reads); the Session driver overrides it.
    fn stage_events(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _quantum: usize,
        _stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        crate::events::EventsStageOutcome::default()
    }
    fn tick_collected(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal>;
    /// Fail closed unless an implementation reads the actual owning Capture.
    /// `Ok(None)` passes the Capture's validated "no call of this original
    /// waits at Q" through unchanged; every refusal stays a refusal.
    fn pending_h0_at_q_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        _raw: &RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
        _discovery: &DiscoveryDomain,
    ) -> Result<Option<usize>, SemanticRefusal> {
        Err(SemanticRefusal::ProviderStorage)
    }
    /// Fail closed unless the same native/Capture owner supplies the operation.
    fn resolve_pending_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
        _discovery: &DiscoveryDomain,
        _report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Expire the no-progress guard's true stall through the owning Capture.
    /// Fail closed unless the same H0 owner supplies the operation.
    fn expire_collected_h0_for_guard(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn prepare_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
    ) -> anyhow::Result<()>;
    #[allow(clippy::too_many_arguments)] // Move the original optional negative beside the existing subject borrows.
    fn consume_birth(
        &mut self,
        lane: &mut AttestedSemanticLane,
        candidate: H0BirthCandidate,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal>;
    fn acquire_absence(
        &mut self,
        lane: &mut AttestedSemanticLane,
        binding: &SemanticCallerBinding,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, BirthObservationRefusal>;
    fn absence_query_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        object: PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize>;
    fn with_native<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal>;
}

enum Demand {
    Requested {
        engine_changed: bool,
    },
    Bound {
        original: RawQuantumIdentity,
        base_revision: u64,
    },
    Published(BatchReceipt),
}

enum RunState {
    Runnable,
    // Blocks callbacks; it grants no disposal or replay permission. The
    // original phase and the coordinator's completion context remain owned.
    DispositionRequired(SemanticRefusal),
}

/// Scalar failure, H3 and active-result tags; no proof payload is copied.
#[cfg(test)]
type JointAuditDiagnostic = (
    Option<crate::semantics_objects::journal::JournalGap>,
    &'static str,
    Option<u64>,
    Option<u64>,
    &'static str,
);

struct Collected {
    raw: RawJointQuantum,
    attempted: usize,
    poll: DispatchPoll,
    reports: Option<CollectedReports>,
    /// A Requested demand already took its one fresh pull past a stale
    /// no-backlog poll, so the quiet case still binds after one pull.
    request_pulled: bool,
    /// Consecutive true no-job stalls: incomplete merges that appended no
    /// outcome or receipt, attempted no scan for an awaited key, and saw
    /// no future-deadline job or in-horizon hold. Any progress, scan,
    /// future deadline or hold resets it; reaching the bound expires the
    /// stuck waiters as unobserved and publishes with joined outcomes kept.
    h0_idle_passes: u32,
    /// The guard trip cause, set when the bound expires the stall and
    /// cleared by the next progressing merge.
    h0_guard_trip: Option<&'static str>,
    /// First-poll timestamp of this quantum: the pre-grant extension
    /// bound starts here. `None` closes like an expired bound.
    pregrant_first_poll: Option<Instant>,
}

impl Collected {
    fn h0_accumulated(&self) -> Option<(usize, usize)> {
        self.reports.as_ref().and_then(|reports| {
            reports
                .batch
                .as_ref()
                .map(|batch| (batch.outcomes.len(), batch.current.len()))
        })
    }

    /// Count one incomplete merge toward the no-progress bound. Returns
    /// true when the bound trips a true no-job stall. Any newly
    /// accumulated outcome or receipt resets the count and clears a
    /// stale trip cause, as does any scan attempted for an awaited key
    /// (even if refused), any job for an awaited key with a future
    /// deadline, or any retained hold inside its horizon — so only a
    /// waiter set with no job, no hold, no deadline and no scan can
    /// trip, and the drive line never publishes a trip that expired
    /// nothing.
    fn note_h0_merge(
        &mut self,
        before: Option<(usize, usize)>,
        has_pending_scans: bool,
        has_future_job: bool,
        has_hold: bool,
    ) -> bool {
        if self.h0_accumulated() != before {
            self.h0_idle_passes = 0;
            self.h0_guard_trip = None;
            return false;
        }
        if has_pending_scans || has_future_job || has_hold {
            self.h0_idle_passes = 0;
            self.h0_guard_trip = None;
            return false;
        }
        self.h0_idle_passes = self.h0_idle_passes.saturating_add(1);
        self.h0_idle_passes >= H0_NO_PROGRESS_BOUND
    }
}

enum PendingQResolution {
    Attempted,
    Resolved,
}

/// One output slot beside the SAME Collected owner. Its state records whether
/// the actual Capture callback returned; neither state grants Q/H3 authority.
/// Buffers must drop before their original prepaid lease.
struct PendingQReport {
    report: TickReport,
    resolution: PendingQResolution,
    bytes: usize,
    _storage: ResourceLease,
}

enum FinishDiscovery {
    Pending,
    AtQ,
}
struct FinishControl {
    q: Option<Box<CollectedFinishQ>>,
    // Held only: the Q-box lease refunds when the Finish control drops.
    #[allow(dead_code)]
    q_storage: Option<ResourceLease>,
    discovery: FinishDiscovery,
}

#[allow(clippy::large_enum_variant)] // The complete bounded original stays inline in the paid machine.
enum Phase {
    Idle,
    /// A started ingest-break void whose reservation sweep still owns
    /// work. Holds the machine here, deferring collection and
    /// publication, while the owner's fenced failure and prepaid lease
    /// wait unpublished until the sweep completes (at most 64 leaf
    /// units per credit, INV-2).
    Voiding,
    /// A completed sweep whose stranded staged disposal still owns
    /// work. Holds the machine here, retaining the published fenced
    /// failure and exact per-feed reduction state while deferring
    /// collection and gap disclosure until disposal completes (at most
    /// 64 leaf units per credit: one per feed visit, one per staged
    /// head plus each link walk on its release, INV-2).
    VoidingStaged,
    Collecting(Collected),
    Binding(Collected),
    AwaitH0(Collected),
    PendingQ {
        original: Collected,
        pending: PendingQReport,
    },
    Preparing(Collected),
    PreparationAttempted(Collected),
    FinishStopReady(Collected),
    FinishStopReport {
        original: Collected,
        pending: PendingQReport,
    },
    PreparingAdmissions(Collected),
    BindingKeys {
        original: Collected,
        cursor: usize,
    },
    Ingesting(Collected),
    StagingNegative(Collected),
    Claiming {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    InstallingClosure {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Births {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Staging {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Auditing {
        original: IngestedRaw,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Negative {
        original: RawDisposition,
        identity: RawQuantumIdentity,
        base: u64,
    },
    Audited {
        frame: Option<IngestedJointQuantum>,
        identity: RawQuantumIdentity,
        base: u64,
    },
    PublishedLossPoll {
        receipt: BatchReceipt,
        identity: RawQuantumIdentity,
        base: u64,
        final_original: bool,
        ring_polled: bool,
        stash_insert_polled: bool,
        stash_mismatch_polled: bool,
    },
}

/// One paid accumulator for the original collection's H0 reports. Incoming
/// reports move here before another retry. The extra inline slot preserves an
/// unmerged original on a bounds refusal; it is not another staging queue.
struct CollectedReports {
    batch: Option<SemanticBatch>,
    refused: Option<SemanticBatch>,
    receipt_limit: usize,
    nested_per_receipt: usize,
    nested_limit: usize,
    nested_used: usize,
    _storage: ResourceLease,
}

fn array_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            OWNED_ALLOCATION_PADDING
        })
}

/// Binding budgets computed from measured Binding inputs. A pure function
/// of its arguments so tests can exercise the exact production formula.
/// The queued take-requested refresh interests join the receipt limit:
/// every queued interest can mint one receipt when the tick drains it,
/// so a reservation that ignored them would latch a legitimate burst.
/// Interests created after the snapshot draw from a bounded per-pass
/// headroom instead (creation past it is refused with a typed gap),
/// so the reservation funds a closed total, never an open burst.
struct CollectedBudgets {
    receipt_limit: usize,
    nested_per_receipt: usize,
    nested_limit: usize,
    bytes: usize,
}

fn collected_budgets(
    partitions: usize,
    stashed_count: usize,
    stashed_nested: usize,
    watched_bound: usize,
    queued_refresh_interests: usize,
) -> Option<CollectedBudgets> {
    let receipt_limit = partitions
        .checked_add(stashed_count)?
        .checked_add(REFRESHES_PER_BIND)?
        .checked_add(queued_refresh_interests)?
        .checked_add(crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)?;
    let allocation_limit = receipt_limit.checked_next_power_of_two()?;
    let nested_per_receipt =
        array_bytes::<InstanceId>(MAX_INSTANCES)?.checked_add(watched_bound)?;
    // Nested bytes are bounded globally, not per receipt times the
    // count: every pass receipt names its own partition's current
    // instances from the router's shared minted pool, so the distinct
    // keys together name at most MAX_INSTANCES ids. Each id list is
    // collected with capacity at most twice its length plus one
    // minimal allocation (pinned-toolchain growth law), plus its own
    // padding and one watched-file copy. The merge checks below
    // enforce this cumulative limit before taking any batch.
    let tick_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(partitions.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(partitions.checked_mul(OWNED_ALLOCATION_PADDING)?)?
            .checked_add(partitions.checked_mul(watched_bound)?)
    })()?;
    // The binder runs after the reservation measured the stash and leaves
    // up to REFRESHES_PER_BIND receipts there, each within
    // nested_per_receipt by the merge-time per-receipt check. Reserve four
    // full per-receipt allowances so any four post-reservation receipts
    // fit regardless of id overlap with the tick scans.
    let binder_margin = REFRESHES_PER_BIND.checked_mul(nested_per_receipt)?;
    // Queued take-requested refresh interests each drain into one
    // refresh receipt that re-scans its bound pair, exactly like the
    // binder receipts above: overlap with tick keys is honest, so the
    // shared-pool argument cannot cover them and each needs a full
    // per-receipt allowance (ids plus padding plus its own watched
    // copy) regardless of overlap. Without this term the count fix
    // would admit a burst the byte check then latches. The headroom
    // funds post-snapshot creation, which the admission gate caps at
    // exactly this constant: the two cannot drift apart.
    let queued_margin = queued_refresh_interests
        .checked_add(crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)?
        .checked_mul(nested_per_receipt)?;
    // Outcome-owned invalidation id lists merge into the same accumulator
    // with no receipt of their own, so they need their own bounded term:
    // at most one id list per merged outcome (merged outcomes are capped
    // at MAX_INSTANCES by the count checks), the lists together name at
    // most MAX_INSTANCES distinct minted ids (observation losses name
    // evicted keys, prior-id invalidations name live keys, disjoint
    // within the mint budget), each collected with the pinned growth law.
    let outcome_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(MAX_INSTANCES.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(MAX_INSTANCES.checked_mul(OWNED_ALLOCATION_PADDING)?)
    })()?;
    // Disclosure-owned instance id lists merge into the accumulator
    // with the collected unions' disclosures: same shape as the
    // outcome lists (at most one list per disclosure, the union bound
    // caps the lists at MAX_INSTANCES, the lists together name
    // minted-pool ids, each collected with the pinned growth law).
    // Covered unconditionally: the shared union truncates the
    // incoming tail to the remaining room before appending, moving
    // the lists without growth, so no merge-time charge applies.
    let disclosure_nested = (|| {
        MAX_INSTANCES
            .checked_mul(2)?
            .checked_add(MAX_INSTANCES.checked_mul(4)?)?
            .checked_mul(size_of::<InstanceId>())?
            .checked_add(MAX_INSTANCES.checked_mul(OWNED_ALLOCATION_PADDING)?)
    })()?;
    let nested_limit = tick_nested
        .checked_add(stashed_nested)?
        .checked_add(binder_margin)?
        .checked_add(queued_margin)?
        .checked_add(outcome_nested)?
        .checked_add(disclosure_nested)?;
    // Both the accumulator and the current callback's original buffers
    // coexist. Each Current keeps its actual IDs/watched-file allocation.
    // Empty-input retries resolve those same jobs, never add interests.
    let bytes = (|| {
        size_of::<CollectedReports>()
            .checked_add(array_bytes::<TickOutcome>(MAX_INSTANCES)?.checked_mul(2)?)?
            .checked_add(array_bytes::<CurrentPartitionReceipt>(allocation_limit)?.checked_mul(2)?)?
            .checked_add(array_bytes::<LaneNegative>(MAX_LANE_NEGATIVES)?.checked_mul(2)?)?
            .checked_add(array_bytes::<ReloadNotExcludedReport>(MAX_INSTANCES)?.checked_mul(2)?)?
            .checked_add(nested_limit.checked_mul(2)?)
    })()?;
    Some(CollectedBudgets {
        receipt_limit,
        nested_per_receipt,
        nested_limit,
        bytes,
    })
}

impl CollectedReports {
    fn new(
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticRefusal> {
        // Receipts are minted per input partition, never per record: one
        // scan job per (caller image, provider slot) key, one accepted scan
        // per job per pass (an accepted scan resolves every waiting call of
        // its key, so the job is never requeued), plus whatever the refresh
        // stash still holds and the binder's at most four refresh receipts.
        // Count the distinct CALL partitions with an allocation-free scalar
        // scan, so counting itself needs no lease. Event slots over-approximate
        // attachment file slots (the slot-to-endpoint map is a function), and
        // non-call records mint no jobs, so this count still dominates.
        let records = raw
            .h0_input(lane.domain(), MAX_PENDING)
            .map_err(|_| SemanticRefusal::ProviderStorage)?
            .0;
        let mut partitions = 0usize;
        for (index, record) in records.iter().enumerate() {
            if record.base.event.event_type != event_type::CALL {
                continue;
            }
            let image = record.base.event.image;
            let key = (image.task_cookie, image.exec_id, record.base.event.slot);
            let seen = records[..index].iter().any(|prior| {
                prior.base.event.event_type == event_type::CALL
                    && prior.base.event.image.task_cookie == key.0
                    && prior.base.event.image.exec_id == key.1
                    && prior.base.event.slot == key.2
            });
            if !seen {
                partitions += 1;
            }
        }
        // Stashed refresh receipts drain into this same pass's first tick.
        // They already exist, so measure their exact nested bytes instead
        // of bounding them. An unmeasurable receipt cannot be covered.
        let mut stashed_count = 0usize;
        let mut stashed_nested = 0usize;
        if let Some(live) = lane.live.as_deref() {
            for receipt in live.stashed_refresh.stashed.iter() {
                stashed_count = stashed_count
                    .checked_add(1)
                    .ok_or(SemanticRefusal::ProviderStorage)?;
                stashed_nested = stashed_nested
                    .checked_add(
                        receipt
                            .owned_storage_bytes()
                            .ok_or(SemanticRefusal::ProviderStorage)?,
                    )
                    .ok_or(SemanticRefusal::ProviderStorage)?;
            }
        }
        let mut watched_bound = 0;
        for object in lane.subset().required().keys() {
            watched_bound = watched_bound.max(
                lane.subset()
                    .pins()
                    .retained_target_copy_allocation_charge(*object)
                    .ok_or(SemanticRefusal::ProviderStorage)?,
            );
        }
        // Queued take-requested refresh interests drain into this same
        // pass's ticks, one receipt each. The pass opens its interest
        // budget here (resetting the post-snapshot creation counter
        // and measuring the queue under one lock); later creates draw
        // from the funded headroom and refuse past it, so the pass
        // funds a closed total. Without a live lane there is no
        // capture to queue on, hence no interests to fund.
        let queued_refresh_interests = lane
            .live
            .as_deref()
            .map_or(0, |live| live.capture.begin_refresh_interest_pass());
        let budgets = collected_budgets(
            partitions,
            stashed_count,
            stashed_nested,
            watched_bound,
            queued_refresh_interests,
        )
        .ok_or(SemanticRefusal::ProviderStorage)?;
        let storage = reserve
            .reserve(budgets.bytes)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        let mut outcomes = Vec::new();
        let mut current = Vec::new();
        let mut negatives = Vec::new();
        let mut reload_not_excluded = Vec::new();
        outcomes
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        current
            .try_reserve_exact(budgets.receipt_limit)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        negatives
            .try_reserve_exact(MAX_LANE_NEGATIVES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        reload_not_excluded
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        if outcomes.capacity() != MAX_INSTANCES
            || current.capacity() != budgets.receipt_limit
            || negatives.capacity() != MAX_LANE_NEGATIVES
            || reload_not_excluded.capacity() != MAX_INSTANCES
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        Ok(Self {
            batch: Some(SemanticBatch {
                domain: lane.domain(),
                outcomes,
                current,
                negatives,
                observed_ns: 0,
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
                has_pending_scans: false,
                awaited_jobs_pending: false,
                awaited_hold_pending: false,
                reload_not_excluded,
                continued_across_global: 0,
                joined_across_global: 0,
                reload_shed: 0,
                take_refresh_shed: 0,
                take_refresh_stale: 0,
            }),
            refused: None,
            receipt_limit: budgets.receipt_limit,
            nested_per_receipt: budgets.nested_per_receipt,
            nested_limit: budgets.nested_limit,
            nested_used: 0,
            _storage: storage,
        })
    }

    #[cfg(test)]
    fn for_test(
        domain: crate::attach::capture::NativeDomainId,
        budgets: CollectedBudgets,
        storage: ResourceLease,
    ) -> Result<Self, SemanticRefusal> {
        let mut outcomes = Vec::new();
        let mut current = Vec::new();
        let mut negatives = Vec::new();
        let mut reload_not_excluded = Vec::new();
        outcomes
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        current
            .try_reserve_exact(budgets.receipt_limit)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        negatives
            .try_reserve_exact(MAX_LANE_NEGATIVES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        reload_not_excluded
            .try_reserve_exact(MAX_INSTANCES)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        if outcomes.capacity() != MAX_INSTANCES
            || current.capacity() != budgets.receipt_limit
            || negatives.capacity() != MAX_LANE_NEGATIVES
            || reload_not_excluded.capacity() != MAX_INSTANCES
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        Ok(Self {
            batch: Some(SemanticBatch {
                domain,
                outcomes,
                current,
                negatives,
                observed_ns: 0,
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
                has_pending_scans: false,
                awaited_jobs_pending: false,
                awaited_hold_pending: false,
                reload_not_excluded,
                continued_across_global: 0,
                joined_across_global: 0,
                reload_shed: 0,
                take_refresh_shed: 0,
                take_refresh_stale: 0,
            }),
            refused: None,
            receipt_limit: budgets.receipt_limit,
            nested_per_receipt: budgets.nested_per_receipt,
            nested_limit: budgets.nested_limit,
            nested_used: 0,
            _storage: storage,
        })
    }

    #[cfg(test)]
    fn receipt_limit_for_test(&self) -> usize {
        self.receipt_limit
    }

    #[cfg(test)]
    fn nested_per_receipt_for_test(&self) -> usize {
        self.nested_per_receipt
    }

    #[cfg(test)]
    fn nested_limit_for_test(&self) -> usize {
        self.nested_limit
    }

    #[cfg(test)]
    fn nested_used_for_test(&self) -> usize {
        self.nested_used
    }

    fn merge(&mut self, mut incoming: SemanticBatch) -> Result<bool, SemanticRefusal> {
        let batch = self.batch.as_mut().expect("not staged until H0 finishes");
        // The cumulative nested check mirrors the count checks: measure the
        // incoming receipts' and outcomes' exact bytes first. An
        // unmeasurable entry, an overflowing sum, or a total past the
        // prepaid limit refuses before any field moves; the retained
        // incoming batch keeps its diagnosis.
        let incoming_nested: Option<usize> = incoming
            .current
            .iter()
            .try_fold(0usize, |sum, receipt| {
                sum.checked_add(receipt.owned_storage_bytes()?)
            })
            .and_then(|sum| {
                incoming.outcomes.iter().try_fold(sum, |sum, outcome| {
                    sum.checked_add(outcome.owned_storage_bytes()?)
                })
            });
        let nested_total = incoming_nested.and_then(|nested| self.nested_used.checked_add(nested));
        let fits = incoming.domain == batch.domain
            && batch
                .outcomes
                .len()
                .checked_add(incoming.outcomes.len())
                .is_some_and(|count| count <= MAX_INSTANCES)
            && batch
                .current
                .len()
                .checked_add(incoming.current.len())
                .is_some_and(|count| count <= self.receipt_limit)
            && batch
                .negatives
                .len()
                .checked_add(incoming.negatives.len())
                .is_some_and(|count| count <= MAX_LANE_NEGATIVES)
            && incoming.current.iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= self.nested_per_receipt)
            })
            && nested_total.is_some_and(|total| total <= self.nested_limit);
        if !fits {
            self.refused = Some(incoming);
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.nested_used = nested_total.expect("the fits check measured this same total");
        batch.outcomes.append(&mut incoming.outcomes);
        batch.current.append(&mut incoming.current);
        batch.negatives.append(&mut incoming.negatives);
        // The disclosure quadrant unions through the shared helper
        // under the same cumulative cap: past the cap the incoming
        // tail sheds (counted on the carried shed) and the merge
        // still succeeds — disclosures never refuse the merge. The
        // incoming batch is consumed, so its carried shed moves too.
        let shed = union_reload_disclosures(
            &mut batch.reload_not_excluded,
            &mut batch.continued_across_global,
            &mut batch.joined_across_global,
            std::mem::take(&mut incoming.reload_not_excluded),
            incoming.continued_across_global,
            incoming.joined_across_global,
        );
        batch.reload_shed = batch
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut incoming.reload_shed));
        batch.take_refresh_shed = batch
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut incoming.take_refresh_shed));
        batch.take_refresh_stale = batch
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut incoming.take_refresh_stale));
        batch.observed_ns = batch.observed_ns.max(incoming.observed_ns);
        // A resolved old floor must not strand its own collection forever.
        batch.awaiting_floor = incoming.awaiting_floor;
        batch.shed_floor = batch
            .shed_floor
            .into_iter()
            .chain(incoming.shed_floor)
            .min();
        batch.exhausted |= incoming.exhausted;
        Ok(batch.awaiting_floor.is_none())
    }

    /// Refuse before taking any produced field. The accumulator's original
    /// capacities already cover the union, so this transfer cannot allocate.
    fn merge_pending_q(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        incoming: &mut TickReport,
    ) -> Result<bool, SemanticRefusal> {
        let batch = self.batch.as_mut().ok_or(SemanticRefusal::Unavailable)?;
        let outcomes = batch.outcomes.len().checked_add(incoming.outcomes().len());
        let current = batch.current.len().checked_add(incoming.current().len());
        let incoming_nested: Option<usize> = incoming
            .current()
            .iter()
            .try_fold(0usize, |sum, receipt| {
                sum.checked_add(receipt.owned_storage_bytes()?)
            })
            .and_then(|sum| {
                incoming.outcomes().iter().try_fold(sum, |sum, outcome| {
                    sum.checked_add(outcome.owned_storage_bytes()?)
                })
            });
        let nested_total = incoming_nested.and_then(|nested| self.nested_used.checked_add(nested));
        if self.refused.is_some()
            || domain != batch.domain
            || !outcomes
                .is_some_and(|count| count <= MAX_INSTANCES && count <= batch.outcomes.capacity())
            || !current.is_some_and(|count| {
                count <= self.receipt_limit && count <= batch.current.capacity()
            })
            || !incoming.current().iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= self.nested_per_receipt)
            })
            || !nested_total.is_some_and(|total| total <= self.nested_limit)
        {
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.nested_used = nested_total.expect("the merge checks measured this same total");
        batch.awaiting_floor = incoming.awaiting_floor();
        batch.shed_floor = batch
            .shed_floor
            .into_iter()
            .chain(incoming.shed_floor())
            .min();
        batch.exhausted |= incoming.exhausted();
        batch.observed_ns = batch
            .observed_ns
            .max(crate::discovery::caller_registry::now_ns());
        // The pending report's disclosure quadrant joins the
        // accumulator through the shared helper, like `merge`: shed
        // instead of refuse past the cumulative cap, counts always
        // max-merged, and the report's carried shed moves too.
        let shed = union_reload_disclosures(
            &mut batch.reload_not_excluded,
            &mut batch.continued_across_global,
            &mut batch.joined_across_global,
            std::mem::take(&mut incoming.reload_not_excluded),
            incoming.continued_across_global,
            incoming.joined_across_global,
        );
        batch.reload_shed = batch
            .reload_shed
            .saturating_add(shed)
            .saturating_add(std::mem::take(&mut incoming.reload_shed));
        batch.take_refresh_shed = batch
            .take_refresh_shed
            .saturating_add(std::mem::take(&mut incoming.take_refresh_shed));
        batch.take_refresh_stale = batch
            .take_refresh_stale
            .saturating_add(std::mem::take(&mut incoming.take_refresh_stale));
        incoming.continued_across_global = 0;
        incoming.joined_across_global = 0;
        let mut outcomes = incoming.take_outcomes();
        let mut current = incoming.take_current();
        batch.outcomes.append(&mut outcomes);
        batch.current.append(&mut current);
        drop(outcomes);
        drop(current);
        Ok(batch.awaiting_floor.is_none())
    }
}

/// Which Staging sub-exit refused, retained for diagnosis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingDetail {
    /// The per-admission staging step refused with its exact typed
    /// refusal, at this stage cursor. The terminal cause reads the
    /// refusal, never the phase alone.
    StageNext {
        reason: crate::semantics_objects::journal::joint_driver::RawQuantumRefusal,
        stage: usize,
    },
    /// The batch completion check found this cursor state.
    Finish {
        claim: usize,
        stage: usize,
        len: usize,
        domain: bool,
    },
}

impl std::fmt::Display for StagingDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StageNext { reason, stage } => {
                write!(f, "stage_next:{}@{stage}", reason.code())
            }
            Self::Finish {
                claim,
                stage,
                len,
                domain,
            } => write!(
                f,
                "finish:claim={claim},stage={stage},len={len},domain={domain}"
            ),
        }
    }
}

/// Which overload producer the terminal Joint latch came from: the typed
/// cause the exit hold reads to decide the terminal fold. Exactly the
/// latch shapes the running re-arm admits as transient, plus the two
/// watchdog trips (whose shape-gate exclusion is timing, never nature):
/// a staging or admission refusal, a re-arm-admittable audit-step latch,
/// or a standing no-progress trip. Any other latch (an audit subject-check
/// refusal, a finish-internal refusal, any other phase) maps to `None`:
/// an internal fault, never an overload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointOverloadCause {
    /// The terminal latch sits at Staging with a retained overload-shaped
    /// `StageNext` refusal (resource exhaustion or transient staging
    /// contention, including `Admission`): a staging or admission
    /// refusal under load. The `Finish` sub-exit and internal
    /// `StageNext` refusals never type.
    Staging,
    /// The terminal latch sits at the audit step in the transient shape
    /// the running re-arm admits (Auditing without an audit subject-check
    /// refusal, or Audited with its frame): mid-run this re-arms past an
    /// abandoned quantum; at the hold only the active finish (or stop)
    /// kept it standing.
    Rearm,
    /// The running audit no-progress watchdog tripped on the terminal latch.
    AuditWatchdog,
    /// The finish no-progress watchdog tripped on the terminal latch.
    FinishWatchdog,
}

/// The recorded Audited no-progress trip: the wall-time bound fired on a
/// wedged finish or a wedged running publication. Commit-free by
/// necessity: the wedged publication stands in front of the commit, so
/// the staged gap cannot commit while the wedge stands; the exit hold
/// reads this flag and names the wedge on stderr instead. Counts only;
/// no identities, paths or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FinishNoProgressTrip {
    /// Consecutive no-progress Audited polls observed when the bound fired.
    pub(crate) polls: u32,
    /// Wall time stalled without progress when the bound fired.
    pub(crate) stalled: Duration,
}

/// One completed watchdog barrier decision retained in the stalled
/// frame: a barrier-free scan can consume exactly its reserve, which
/// would otherwise starve the park on every retry (a fresh full scan
/// each tick). The next tick reuses the retained decision and hands
/// its reserve to the park instead. The decision invalidates when
/// the frame or the frontier changes.
#[derive(Clone, Copy, PartialEq, Eq)]
struct WatchdogBarrierDecision {
    identity: RawQuantumIdentity,
    frontier: ConsumptionOrdinal,
    barrier: bool,
}
impl WatchdogBarrierDecision {
    fn matches(&self, identity: RawQuantumIdentity, frontier: ConsumptionOrdinal) -> Option<bool> {
        (self.identity == identity && self.frontier == frontier).then_some(self.barrier)
    }
}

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

impl LiveJointMachine {
    pub(crate) fn new(
        producers: &SessionDrainProducers,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticRefusal> {
        let storage = reserve
            .reserve(size_of::<Self>())
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        Ok(Self {
            producers: producers.clone(),
            ledger: None,
            phase: Some(Phase::Idle),
            state: RunState::Runnable,
            latched_at_step: false,
            grant: None,
            staging_detail: None,
            births: RetainedJointBirths::new(),
            absence_binding: 0,
            absence_after: None,
            absence_entry: 0,
            absence_done: false,
            absence_revision: 0,
            absence_required: 0,
            unpaid_void_yields: 0,
            demand: None,
            prepared_base: 0,
            pregrant_close_counts: PregrantCloseCounts::default(),
            finish: None,
            finish_original: None,
            finish_disposed: None,
            finish_completed: None,
            finish_receipt: None,
            finish_storage_retries: 0,
            finish_no_progress_polls: 0,
            finish_no_progress_since: None,
            finish_no_progress_trip: None,
            audit_no_progress_polls: 0,
            audit_no_progress_trip: None,
            watchdog_barrier_decision: None,
            skip_absence_once: false,
            rearm_eligible: false,
            running_rearms: 0,
            birth_merge_refused: 0,
            rearm_window: [None; RUNNING_REARM_LIMIT as usize],
            #[cfg(test)]
            posed_rearm_now: None,
            rearm_refusal: None,
            audit_refusal: None,
            audit_refusal_detail: None,
            #[cfg(test)]
            refuse_finish_q_merge_once: false,
            #[cfg(test)]
            refuse_pending_q_merge_once: false,
            #[cfg(test)]
            inject: None,
            #[cfg(test)]
            pose_no_progress_poll: false,
            #[cfg(test)]
            pose_pregrant_close_timeout: false,
            _storage: storage,
        })
    }

    /// Pose (or clear) an Audited stall: while posed, Audited polls
    /// skip the commit and report Pending without spending, as a live
    /// no-progress poll would. The pose covers running polls too (the
    /// finish twin only poses around finish polls, so it is unaffected).
    #[cfg(test)]
    pub(crate) fn pose_no_progress_poll_for_test(&mut self, on: bool) {
        self.pose_no_progress_poll = on;
    }

    /// Pose (or clear) an expired pre-grant extension bound: while
    /// posed, the Collecting arm closes as if the wall-time bound
    /// expired, so the bound twin never waits it out.
    #[cfg(test)]
    pub(crate) fn pose_pregrant_close_timeout_for_test(&mut self, on: bool) {
        self.pose_pregrant_close_timeout = on;
    }

    /// Set (or clear) the Collecting quantum's first-poll stamp, so
    /// the twin can exercise the real wall-time comparison without
    /// waiting it out. Panics outside Collecting: the bound is read
    /// only there, and a silent no-op would fake the timeout.
    #[cfg(test)]
    pub(crate) fn set_pregrant_first_poll_for_test(&mut self, since: Option<Instant>) {
        let Some(Phase::Collecting(original)) = self.phase.as_mut() else {
            panic!("the pre-grant bound is read only in Collecting");
        };
        original.pregrant_first_poll = since;
    }

    /// Backdate (or clear) the current stall-clock start, so the twin
    /// can pose a stall of any wall-time age without waiting it out.
    #[cfg(test)]
    pub(crate) fn set_finish_no_progress_since_for_test(&mut self, since: Option<Instant>) {
        self.finish_no_progress_since = since;
    }

    /// Pose (or clear) the boot clock the running re-arm window
    /// reads, so the twin can age re-arms past the window without
    /// waiting it out. Production never sets this.
    #[cfg(test)]
    pub(crate) fn set_rearm_clock_for_test(&mut self, now: Option<u64>) {
        self.posed_rearm_now = now.map(Some);
    }

    /// Pose a failed boot-clock read for the running re-arm window
    /// (twins only): `rearm_now` then reports the failure exactly as
    /// a failed production read would.
    #[cfg(test)]
    pub(crate) fn fail_rearm_clock_for_test(&mut self) {
        self.posed_rearm_now = Some(None);
    }

    /// Boot clock for the running re-arm window, in nanoseconds: the
    /// posed test clock when set, else `CLOCK_BOOTTIME`, which keeps
    /// ticking across a suspend. `None` exactly when the clock read
    /// fails; the gate then fails closed.
    pub(crate) fn rearm_now(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(posed) = self.posed_rearm_now {
            return posed;
        }
        crate::discovery::pause::boot_ns()
    }

    /// Drop the re-arm stamps older than [`RUNNING_REARM_WINDOW`], so
    /// only the current rate counts against the bound.
    fn prune_rearm_window(&mut self, now: u64) {
        for slot in &mut self.rearm_window {
            if slot.is_some_and(|stamp| {
                Duration::from_nanos(now.saturating_sub(stamp)) >= RUNNING_REARM_WINDOW
            }) {
                *slot = None;
            }
        }
    }

    /// The recorded Audited no-progress trip, if the wall-time bound fired.
    #[cfg(test)]
    pub(crate) fn finish_no_progress_trip_for_test(&self) -> Option<FinishNoProgressTrip> {
        self.finish_no_progress_trip
    }

    /// The recorded running-commit Audited no-progress trip, if fired.
    #[cfg(test)]
    pub(crate) fn audit_no_progress_trip_for_test(&self) -> Option<FinishNoProgressTrip> {
        self.audit_no_progress_trip
    }

    /// Running quanta abandoned and re-armed past (the stop gap's count).
    #[cfg(test)]
    pub(crate) fn running_rearms_for_test(&self) -> u32 {
        self.running_rearms
    }

    /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
    /// collected batches refused at the accumulator merge.
    pub(crate) fn birth_merge_refused(&self) -> u64 {
        self.birth_merge_refused
    }

    /// Count one merge-refused batch's birth-bearing receipts into
    /// the funnel. The refused batch is never retried, so this counts
    /// exactly once.
    fn note_merge_refused_births(&mut self, original: &Collected) {
        let births = original
            .reports
            .as_ref()
            .and_then(|reports| reports.refused.as_ref())
            .map_or(0, |refused| {
                crate::semantic_capture::count_birth_receipts(refused.current_receipts())
            });
        self.birth_merge_refused = self.birth_merge_refused.saturating_add(births);
    }

    /// Why the last attempted running re-arm was refused (`None`
    /// when none was attempted or the last one succeeded).
    #[cfg(test)]
    pub(crate) fn rearm_refusal_for_test(&self) -> Option<RunningRearmRefusal> {
        self.rearm_refusal
    }

    /// Pose a begun finish on a latched machine: no production path
    /// latches with finish state set (running service refuses early
    /// with a finish, `begin_finish` refuses when latched), so the
    /// finish twin poses the re-arm denial directly.
    #[cfg(test)]
    pub(crate) fn pose_finish_for_test(&mut self) {
        self.finish = Some(FinishControl {
            q: None,
            q_storage: None,
            discovery: FinishDiscovery::Pending,
        });
    }

    /// Pose the latched quantum as a finish original: the realistic
    /// finish shape at Audited. Panics outside Audited.
    #[cfg(test)]
    pub(crate) fn pose_finish_original_for_test(&mut self) {
        let Some(Phase::Audited { identity, .. }) = self.phase.as_ref() else {
            panic!("the finish-original pose needs the latched Audited phase");
        };
        self.finish_original = Some(*identity);
    }

    /// Pose a finish no-progress trip on a latched machine (the twin
    /// for the finish-side wall-time bound).
    #[cfg(test)]
    pub(crate) fn pose_finish_no_progress_trip_for_test(&mut self) {
        self.finish_no_progress_trip = Some(FinishNoProgressTrip {
            polls: 1,
            stalled: Duration::from_secs(6),
        });
    }

    /// Pose a running audit no-progress trip on a latched machine (the
    /// twin for the running-side wall-time bound, mirroring the finish
    /// pose above).
    #[cfg(test)]
    pub(crate) fn pose_audit_no_progress_trip_for_test(&mut self) {
        self.audit_no_progress_trip = Some(FinishNoProgressTrip {
            polls: 1,
            stalled: Duration::from_secs(6),
        });
    }

    /// Pose a seal failure on the retained Audited frame (the stuck-
    /// consumer twin's stand-in for any production Retry-pin): the next
    /// delivery serves this failure instead of sealing. The posed
    /// failure carries no buffers, so it needs no storage lease.
    #[cfg(test)]
    pub(crate) fn pose_frame_failure_for_test(
        &mut self,
        failure: crate::semantics_objects::journal::SealFailure,
    ) {
        let Some(Phase::Audited { frame, .. }) = self.phase.as_mut() else {
            panic!("the frame-failure pose needs the Audited phase");
        };
        let Some(frame) = frame.as_mut() else {
            panic!("the frame-failure pose needs the retained frame");
        };
        frame.set_posed_failure_for_test(failure);
    }

    /// Consumer states of the retained Audited frame, if one stands:
    /// (feed id, state label, streak, parked) in cursor order. Empty
    /// when no frame stands.
    #[cfg(test)]
    pub(crate) fn frame_consumer_states_for_test(
        &self,
    ) -> Vec<(
        crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        &'static str,
        u32,
        bool,
    )> {
        match self.phase.as_ref() {
            Some(Phase::Audited {
                frame: Some(frame), ..
            }) => frame.consumer_states_for_test(),
            _ => Vec::new(),
        }
    }

    /// Drive the retained Audited frame's park directly with a
    /// controlled budget (no watchdog clock): yields and resumes
    /// like the production park path. Panics without a frame.
    #[cfg(test)]
    pub(crate) fn park_for_test(
        &mut self,
        budget: &mut usize,
    ) -> crate::semantics_objects::journal::joint_audit::ParkProgress {
        let Some(Phase::Audited { frame, .. }) = self.phase.as_mut() else {
            panic!("the park probe needs the Audited phase");
        };
        let Some(frame) = frame.as_mut() else {
            panic!("the park probe needs the retained frame");
        };
        frame.park_stuck_consumers_bounded(budget)
    }

    /// The current transaction's Collected, across every phase that
    /// carries one (the same coverage as `h0_guard_trip_for_test`).
    #[cfg(test)]
    fn collected_mut_for_test(&mut self) -> Option<&mut Collected> {
        match self.phase.as_mut()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value) => Some(value),
            Phase::PendingQ { original, .. }
            | Phase::FinishStopReport { original, .. }
            | Phase::BindingKeys { original, .. } => Some(original),
            _ => None,
        }
    }

    /// Pose (or clear) a stale guard-trip cause on the current
    /// transaction, so the twin can stage the cause the PendingQ path
    /// would leave behind without reaching that unreachable path.
    #[cfg(test)]
    pub(crate) fn pose_h0_guard_trip_for_test(&mut self, cause: Option<&'static str>) {
        self.collected_mut_for_test()
            .expect("a transaction Collected carries the guard cause")
            .h0_guard_trip = cause;
    }

    /// Drive one real `note_h0_merge` against the current transaction
    /// with chosen signals, so the twin can pin each reset site
    /// deterministically.
    #[cfg(test)]
    pub(crate) fn note_h0_merge_for_test(
        &mut self,
        before: Option<(usize, usize)>,
        has_pending_scans: bool,
        has_future_job: bool,
        has_hold: bool,
    ) -> bool {
        self.collected_mut_for_test()
            .expect("a transaction Collected carries the guard count")
            .note_h0_merge(before, has_pending_scans, has_future_job, has_hold)
    }

    /// The latched shapes a running re-arm admits: an `Unavailable`
    /// refusal at the audit step or while staging, outside any Finish
    /// and without a finish no-progress trip — at Audited with the
    /// retained frame still held, at Auditing (the audit refused
    /// before it ran, holding the ingested quantum and its untaken
    /// H3 disposition), or at Staging (the same ingested quantum
    /// plus the prepared batch mid-staging). A running audit trip
    /// admits too: the stuck frame is abandoned with counted named
    /// gaps and the lane re-arms for new frames (owner
    /// partial-not-stop), bounded by the re-arm rate window like any
    /// other interruption. The re-arm disposes exactly that custody
    /// in full (the frame through
    /// `abandon_unfinished_joint_publication`, which also drains a
    /// stranded prepared batch S1; the unaudited quantum by taking
    /// its H3 slot as the audit would and dropping it); every other
    /// phase keeps Raw/H8/report custody no running path may drop
    /// or replay.
    fn running_rearm_shape(&self, reason: SemanticRefusal) -> bool {
        self.running_rearm_shape_refusal(reason).is_none()
    }

    /// The first latched-shape check a running re-arm fails, in the
    /// gate's order: `None` exactly when
    /// [`Self::running_rearm_shape`] admits.
    fn running_rearm_shape_refusal(&self, reason: SemanticRefusal) -> Option<RunningRearmRefusal> {
        if reason != SemanticRefusal::Unavailable {
            return Some(RunningRearmRefusal::NotTransient);
        }
        if self.finish.is_some() || self.finish_original.is_some() {
            return Some(RunningRearmRefusal::FinishActive);
        }
        if self.finish_no_progress_trip.is_some() {
            return Some(RunningRearmRefusal::WatchdogTripped);
        }
        match self.phase {
            Some(Phase::Audited { frame: Some(_), .. }) => None,
            Some(Phase::Audited { .. }) => Some(RunningRearmRefusal::FrameMissing),
            Some(Phase::Auditing { .. }) => None,
            Some(Phase::Staging { .. }) => None,
            _ => Some(RunningRearmRefusal::WrongPhase),
        }
    }

    /// Re-arm a running machine past one transient refusal or running
    /// audit trip ("partial, never stop"): abandon only the refused
    /// quantum through the same named abandon the exit hold uses
    /// (which also drains a Staging latch's stranded prepared batch
    /// S1), discard exactly the feeds that staged this quantum, and
    /// record a scoped break so the next Idle collect voids the stuck
    /// session's history (named) while healthy sessions keep staged
    /// proof and re-prove above their own fences — then resume at
    /// Idle. The refused phase is never re-run and its frame never
    /// resumes. Admitted latches: Auditing, Audited with its frame,
    /// and Staging (same ingested custody as Auditing, plus the
    /// prepared batch the abandon drains). `None` admits no re-arm
    /// and changes nothing: the latch stands for the driver's hold
    /// (any other latched shape, a Finish, a finish no-progress
    /// trip, the rate bound, a lane no longer live, or a lane whose
    /// next collect cannot re-sync). A running audit trip re-arms:
    /// its stuck frame is the abandoned quantum.
    /// A frame abandon that still leaves a publication standing also
    /// returns `None`; the hold's own abandon then finds it exactly as
    /// it would have. `Some(true)` when the abandoned publication was
    /// the bound commit demand's (an applied abandon published its
    /// work; an unapplied one cancelled its registry phase but kept
    /// the staged facts, which publish one pass late), `Some(false)`
    /// otherwise (an unbound demand is kept).
    pub(crate) fn rearm_after_running_refusal(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &str,
    ) -> Option<bool> {
        let RunState::DispositionRequired(latched) = self.state else {
            return None;
        };
        // Every refusal below records its cause for the stop gap;
        // the gate order is unchanged, only named.
        if !self.rearm_eligible {
            // The latch-time shape failed, a previous attempt spent
            // the flag, or the refusal came from outside the audited
            // pass (the unlinked discovery reader stops the lane
            // without an eligibility check): the current shape still
            // fails, so it names the cause; a passing shape here is
            // that outside refusal at the audit step.
            let refusal = self
                .running_rearm_shape_refusal(latched)
                .unwrap_or(RunningRearmRefusal::Consumed);
            self.rearm_refusal = Some(refusal);
            return None;
        }
        if let Some(refusal) = self.running_rearm_shape_refusal(latched) {
            self.rearm_refusal = Some(refusal);
            return None;
        }
        // An unreadable clock fails closed: without a stamp the
        // window cannot bound, so the lane stops, named for the
        // clock — never as the spent bound, which no re-arm spent.
        let Some(now) = self.rearm_now() else {
            self.rearm_refusal = Some(RunningRearmRefusal::ClockUnread);
            return None;
        };
        self.prune_rearm_window(now);
        if self.rearm_window.iter().all(Option::is_some) {
            self.rearm_refusal = Some(RunningRearmRefusal::BoundSpent);
            return None;
        }
        if !lane.is_live()
            || lane.is_finished()
            || lane.exit_retained
            || lane.domain() != self.producers.native_domain()
        {
            self.rearm_refusal = Some(RunningRearmRefusal::LaneNotLive);
            return None;
        }
        // A lane whose next collect cannot re-sync (a stopped adapter,
        // or a spent frontier on a linked lane) stops at once: the
        // void-and-fence recovery the re-arm relies on refuses there,
        // so spending the bound on it only delays the named stop.
        if !coordinator
            .joint_capture()
            .adapter()
            .lost_quantum_can_resync(self.producers.journal_linked())
        {
            self.rearm_refusal = Some(RunningRearmRefusal::CannotResync);
            return None;
        }
        self.rearm_eligible = false;
        // Preserve the retained frame's stuck provenance before the
        // abandon consumes the frame: proven-stuck consumers (streak,
        // park or failure) narrow the discard — and the void scope
        // after it — to their feeds, so touched-but-healthy sessions
        // keep their fresh and carried work for retry. An ambiguous
        // frame (no provenance) keeps the touched-set scope.
        let proven_stuck = match self.phase.as_ref() {
            Some(Phase::Audited {
                frame: Some(frame), ..
            }) => frame.provenance_stuck_feed_ids(),
            _ => Vec::new(),
        };
        // Preserve the Staging sub-exit for the counted gap before
        // the phase resets below: only a Staging latch names its
        // cause (a stale detail from an older Staging pass must
        // never leak into another phase's re-arm).
        let staging_cause = match self.phase {
            Some(Phase::Staging { .. }) => self.staging_detail,
            _ => None,
        };
        let frame = self.take_abandoned_frame();
        coordinator.abandon_unfinished_joint_publication(lane, frame, reason.to_string());
        if coordinator.publication_pending() {
            self.rearm_refusal = Some(RunningRearmRefusal::PublicationPending);
            return None;
        }
        // An applied abandon strands staged-but-unreduced calls whose
        // history the void will fence; discard exactly the stuck
        // session's feeds (pure disposal: custody released exactly,
        // no reduction, no preservation, no replay) and count them as
        // the stuck session's named loss, so the recovery verifies
        // against exactly its own history. Provenance narrows the set
        // to proven-stuck feeds and spares touched-but-healthy ones
        // for retry; without provenance every feed that staged this
        // quantum is the stuck session. An unapplied abandon staged
        // nothing, so this discards zero there.
        let (stuck_feeds, discarded_calls, discarded_feeds) = if proven_stuck.is_empty() {
            coordinator.discard_stuck_session_staged()
        } else {
            coordinator.discard_proven_stuck_session(&proven_stuck)
        };
        // Reseeded-segment liveness: a reseed arm that stages into
        // stuck audits degrades back to S1 after a short streak
        // (with a cooldown and a counted gap) instead of spending
        // the re-arm bound until the lane stops. Pristine feeds
        // never take part.
        coordinator.note_reseeded_stuck_passes(&stuck_feeds, now);
        // A refusal at Auditing or Staging came before the audit ran:
        // the machine still holds the ingested quantum, and the
        // coordinator its untaken H3 disposition. Take that slot
        // exactly as the audit would have, so the finalizer matches
        // an Audited re-arm's dropped frame; the ingested quantum
        // drops with the phase below. Its calls stay counted (the
        // cancelled publication kept their staged registry facts,
        // and the abandon drained the stranded prepared batch S1)
        // and its journal custody is voided, named, by the next
        // collect, like any abandoned quantum. An Audited frame
        // already took its slot. A slot held for another producer
        // stops the re-arm instead, named: the next preparation
        // would refuse it anyway, and the hold then finds the
        // abandoned publication as-is.
        if matches!(
            self.phase,
            Some(Phase::Auditing { .. } | Phase::Staging { .. })
        ) {
            match coordinator.take_unaudited_joint_h3(&self.producers) {
                UnauditedH3Take::Taken | UnauditedH3Take::NothingPending => {}
                UnauditedH3Take::ForeignHeld => {
                    self.rearm_refusal = Some(RunningRearmRefusal::H3SlotHeld);
                    return None;
                }
            }
        }
        if self.producers.journal_linked() {
            coordinator.record_scoped_watchdog_break(&stuck_feeds);
        }
        let published = matches!(self.demand, Some(Demand::Bound { .. }));
        if published {
            self.demand = None;
        }
        self.phase = Some(Phase::Idle);
        self.state = RunState::Runnable;
        self.latched_at_step = false;
        // A re-armed Idle episode re-scans absence from scratch (the
        // refusal discarded stuck feeds and recorded a break; covers the
        // latch-at-Idle case where no non-Idle poll cleared the flag).
        self.absence_done = false;
        self.audit_no_progress_polls = 0;
        self.finish_no_progress_polls = 0;
        self.finish_no_progress_since = None;
        // The re-arm consumed the stuck frame the audit trip named; a
        // later stop must not report this trip again. (A finish trip
        // never reaches here: the shape gate refuses it.)
        self.audit_no_progress_trip = None;
        self.unpaid_void_yields = 0;
        // The window bounds; the total only counts, so it saturates, never wraps.
        self.running_rearms = self.running_rearms.saturating_add(1);
        // Diagnostic-only: later audit refusals count as after re-arm.
        coordinator.note_joint_running_rearm();
        let slot = self
            .rearm_window
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("the rate gate left a free window slot");
        *slot = Some(now);
        self.rearm_refusal = None;
        // The re-arm consumed the latch; a later stop must not show its code.
        self.audit_refusal = None;
        self.audit_refusal_detail = None;
        let call_word = if discarded_calls == 1 {
            "call"
        } else {
            "calls"
        };
        let feed_word = if discarded_feeds == 1 {
            "feed"
        } else {
            "feeds"
        };
        let staging_suffix = staging_cause.map_or(String::new(), |detail| {
            format!("; staging refused at {detail}")
        });
        coordinator.note_scope_gap(
            RUNNING_REARM_SUBJECT.to_string(),
            format!(
                "{reason}; discarded {discarded_calls} staged {call_word} from {discarded_feeds} {feed_word} of the stuck session; per-key attribution unknown for those calls; healthy sessions keep staged proof and continue exact; processes started later are tracked{staging_suffix}"
            ),
        );
        Some(published)
    }

    /// Take the retained audit frame for the exit-hold abandon, if
    /// the machine holds one: only the Audited phase carries a
    /// finished audit frame. Anything else leaves the phase
    /// untouched and yields None (the unapplied abandon needs no
    /// frame).
    pub(crate) fn take_abandoned_frame(
        &mut self,
    ) -> Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum> {
        match self.phase.as_mut() {
            Some(Phase::Audited { frame, .. }) => frame.take(),
            _ => None,
        }
    }

    pub(crate) fn begin_commit(&mut self, engine_changed: bool) -> Result<(), JointCommitRefusal> {
        if self.finish.is_some() {
            return Err(JointCommitRefusal::OutstandingRequest);
        }
        if matches!(self.state, RunState::DispositionRequired(_)) {
            return Err(JointCommitRefusal::DispositionRequired);
        }
        if self.demand.is_some() {
            return Err(JointCommitRefusal::OutstandingRequest);
        }
        self.demand = Some(Demand::Requested { engine_changed });
        Ok(())
    }

    /// Latch a refusal from stepping the retained phase through an
    /// advance wrapper (finish or running): the phase names the refusal
    /// for the terminal fold's overload cause. Both wrappers share this
    /// one arming; PendingQ resolve/merge latches assign state directly
    /// (PendingQ never arms a cause), as do all early latches.
    fn latch_step(&mut self, reason: SemanticRefusal) {
        self.state = RunState::DispositionRequired(reason);
        self.latched_at_step = true;
    }

    /// Keep the first Finish refusal. A state already latched at its site
    /// keeps its reason; a retryable `ProviderStorage` refusal counts
    /// toward the per-Finish bound instead of latching at once.
    fn latch_finish(&mut self, reason: SemanticRefusal) {
        if matches!(self.state, RunState::DispositionRequired(_)) {
            return;
        }
        if reason == SemanticRefusal::ProviderStorage {
            self.finish_storage_retries = self.finish_storage_retries.saturating_add(1);
            if self.finish_storage_retries < JOINT_FINISH_STORAGE_RETRIES {
                return;
            }
        }
        self.state = RunState::DispositionRequired(reason);
    }

    /// Whether this Finish latched a disposition refusal.
    pub(crate) fn finish_disposition_required(&self) -> bool {
        matches!(self.state, RunState::DispositionRequired(_))
    }

    /// The latched disposition refusal, if the machine latched one.
    /// The commit-path hold names it in its stop gap so the trigger
    /// stays diagnosable without a diagnostic build.
    pub(crate) fn disposition_reason(&self) -> Option<SemanticRefusal> {
        if let RunState::DispositionRequired(reason) = self.state {
            Some(reason)
        } else {
            None
        }
    }

    /// The typed overload cause of this machine's terminal latch, if the
    /// latch is overload-shaped ([`JointOverloadCause`]). Per-refusal: the
    /// cause derives from the terminal latch's own retained typed
    /// refusal, never the phase alone. Early and structural latches
    /// never type: they leave the predating phase behind. A standing
    /// trip always names its own latch (it fires in the same poll that
    /// latches through an advance wrapper, and only a re-arm success
    /// clears the audit trip, which also clears the latch). A Staging
    /// latch retains its sub-exit detail, and the phase freezes at the
    /// latch, so the detail speaks for this latch only; the `Finish`
    /// sub-exit is a cursor/ownership invariant and never types, while
    /// `StageNext` types only overload-shaped refusals. The re-arm arm
    /// mirrors the running re-arm's own transient shape, minus the
    /// audit subject check, which names an invariant disagreement,
    /// never pressure.
    pub(crate) fn overload_cause(&self) -> Option<JointOverloadCause> {
        // No latch, no cause. The flag travels atomically with the
        // latch (set only beside a step latch, cleared only beside an
        // unlatch), so it implies latchedness; early latches inherit
        // the clear value.
        if !self.latched_at_step {
            return None;
        }
        if self.finish_no_progress_trip.is_some() {
            return Some(JointOverloadCause::FinishWatchdog);
        }
        if self.audit_no_progress_trip.is_some() {
            return Some(JointOverloadCause::AuditWatchdog);
        }
        match self.phase.as_ref() {
            // A step latch at Staging types only through its retained
            // typed refusal: both Staging arms retain their sub-exit
            // detail, and no other path sets it. A finish-internal
            // latch that found a prepared batch mid-staging never
            // reaches here: early latches clear the step flag above.
            // A missing detail (unreachable: every Staging latch arm
            // retains one) fails closed to no cause.
            Some(Phase::Staging { .. })
                if matches!(
                    self.staging_detail,
                    Some(StagingDetail::StageNext { reason, .. })
                        if reason.is_overload_shaped()
                ) =>
            {
                Some(JointOverloadCause::Staging)
            }
            // The re-arm-admittable audit step: an Audited frame the
            // commit refused, or an Auditing latch the subject check did
            // not cause. An audit subject-check refusal stays internal.
            Some(Phase::Audited { frame: Some(_), .. }) | Some(Phase::Auditing { .. })
                if self.audit_refusal.is_none() =>
            {
                Some(JointOverloadCause::Rearm)
            }
            _ => None,
        }
    }

    /// The audit step's internal preflight refusal code, if the
    /// machine latched on the audit itself refusing before it ran.
    /// The driver discloses it on the verbose-only diagnostic line.
    pub(crate) fn audit_refusal(&self) -> Option<&'static str> {
        self.audit_refusal
    }

    /// Which audit conjunct disagreed with a mark, when the latched
    /// refusal is the subject check. The driver discloses it beside
    /// the code on the verbose-only diagnostic line.
    pub(crate) fn audit_refusal_detail(&self) -> Option<&'static str> {
        self.audit_refusal_detail
    }

    /// Whether a Finish began and still owns its control.
    pub(crate) fn finish_begun(&self) -> bool {
        self.finish.is_some()
    }

    /// Latch the request before invoking the existing immediate admission
    /// gate. The same machine retains every later Q/report/frame owner.
    #[allow(dead_code)] // Live Finish entry: the Joint finish driver begins here.
    pub(crate) fn begin_finish_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
    ) -> Result<(), SemanticRefusal> {
        let finished_before = lane.is_finished();
        let duplicate = self.finish.is_some();
        let result = self.begin_finish_inner(lane, coordinator, io);
        if let Err(reason) = &result
            && !finished_before
            && !duplicate
        {
            self.latch_finish(*reason);
        }
        result
    }

    fn begin_finish_inner<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if self.take_inject(FinishSite::ValidateOwner) {
            return Err(SemanticRefusal::Unavailable);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if self.finish.is_some() {
            return Err(SemanticRefusal::Unavailable);
        }
        // A requested Running pull may have set the pulled flag and yielded
        // on an empty drain just before this begin; rows landing after that
        // pull are still unread. Clear the flag so the finish's first
        // advance takes its own fresh pull past the begin.
        if let Some(Phase::Collecting(original)) = self.phase.as_mut() {
            original.request_pulled = false;
        }
        // The observed Q is boxed once so the transfer owner the native
        // carrier compares stays stable across machine moves. A refused
        // box latches at once; no Finish starts without it.
        let q_storage = match coordinator
            .registry()
            .semantic_storage_reserver()
            .reserve(size_of::<CollectedFinishQ>() + OWNED_ALLOCATION_PADDING)
        {
            Ok(storage) => storage,
            Err(_) => {
                self.state = RunState::DispositionRequired(SemanticRefusal::ProviderStorage);
                return Err(SemanticRefusal::ProviderStorage);
            }
        };
        // Preserve an attempted error instead of automatically repeating the
        // native gate callback. This is not a successful Finish disposition.
        self.finish = Some(FinishControl {
            q: None,
            q_storage: Some(q_storage),
            discovery: FinishDiscovery::Pending,
        });
        lane.mark_collected_finish_requested();
        match io.request_finish_stop(lane) {
            Ok(()) => Ok(()),
            Err(reason) => {
                self.state = RunState::DispositionRequired(reason);
                Err(reason)
            }
        }
    }

    /// Bounded service of the same original until actual Finish publication.
    #[allow(dead_code)] // Live Finish entry: the Joint finish driver polls here.
    pub(crate) fn poll_finish_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        let finished_before = lane.is_finished();
        let result = self.poll_finish_inner(lane, coordinator, io, budget);
        if let Err(reason) = &result
            && !finished_before
        {
            self.latch_finish(*reason);
        }
        result
    }

    fn poll_finish_inner<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        if self.take_inject(FinishSite::ValidateOwner) {
            return Err(SemanticRefusal::Unavailable);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        let mut finish = self.finish.take().ok_or(SemanticRefusal::Unavailable)?;
        let result = self.drive_finish(lane, coordinator, io, &mut finish, budget);
        self.finish = Some(finish); // Every result retains this SAME owned Q.
        result
    }

    fn drive_finish<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        finish: &mut FinishControl,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        if !budget.available() {
            return Ok(JointCommitProgress::Pending);
        }
        if finish.q.is_none() {
            budget.spend(1);
            match io.observe_finish_q(lane, self.grant.as_ref()) {
                Ok(q) => finish.q = q.map(Box::new),
                Err(reason) => {
                    self.state = RunState::DispositionRequired(reason);
                    return Err(reason);
                }
            }
            return Ok(JointCommitProgress::Pending);
        }
        let q = finish.q.as_deref().expect("owned observed Q");
        #[cfg(test)]
        if self.take_inject(FinishSite::DiscoveryDomain) {
            return Err(SemanticRefusal::Unavailable);
        }
        let discovery = io.finish_discovery_domain()?.clone();
        if !q.matches_owner(&self.producers, &discovery)
            || self
                .grant
                .as_ref()
                .is_some_and(|grant| !finish_grant_admissible(q, grant, &self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        if matches!(finish.discovery, FinishDiscovery::Pending) {
            // Spend discovery credits up to the hook budget. A credit
            // without moved records still counts when the Engine
            // progressed; only 64 consecutive idle credits yield.
            let mut idle = 0;
            while budget.available() {
                budget.spend(1);
                #[cfg(test)]
                FINISH_Q_ADDR.with(|addr| addr.set(q as *const _ as usize));
                let progress = match io.service_finish_discovery(lane, coordinator, q, 1) {
                    Ok(progress) => progress,
                    Err(reason) => {
                        self.state = RunState::DispositionRequired(reason);
                        return Err(reason);
                    }
                };
                if progress.failed || progress.post_q {
                    self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                    return Err(SemanticRefusal::Unavailable);
                }
                if !progress.backlog {
                    finish.discovery = FinishDiscovery::AtQ;
                    break;
                }
                let moved = progress.records > 0 || io.finish_discovery_progressed(coordinator);
                if moved {
                    idle = 0;
                } else {
                    idle += 1;
                    if idle >= 64 {
                        return Ok(JointCommitProgress::Pending);
                    }
                }
            }
            if matches!(finish.discovery, FinishDiscovery::Pending) {
                return Ok(JointCommitProgress::Pending);
            }
        }
        // No restage here: the finish gated the lane before Q and the
        // producers are already gated, so there is no ring pressure
        // during finish; the bounded drain below consumes directly.
        while budget.available() {
            // The owned Finish guard above permits only its first genuine
            // Raw-minted grant after an observed None. Q itself stays
            // unchanged; the standalone pending-Q wrapper remains strict.
            // When the Capture validates that no call of the original waits
            // at Q any more (a pass refresh between hooks resolved it into
            // the lane stash), nothing is reserved or expired and the
            // ordinary at-Q tick below collects the original instead. An
            // at-Q merge that completes nothing likewise refuses nothing:
            // the incomplete PendingQ merge branch yields back to AwaitH0.
            if matches!(self.phase.as_ref(), Some(Phase::AwaitH0(original)) if original.raw.h0_waiting())
                && self
                    .resolve_checked_pending_h0_at_q(lane, coordinator, io, q, &discovery, budget)?
                    .is_some()
            {
                return Ok(JointCommitProgress::Pending);
            }
            let phase = self.phase.take().expect("retained original Finish phase");
            // Finish prepares handle-less by construction: the run
            // is ending and no loop handle reaches this driver.
            let (phase, progress) =
                self.advance(phase, lane, coordinator, io, budget, Some(q), None);
            self.phase = Some(phase);
            match progress {
                Ok(Step::Published) => {
                    if self.finish_completed.is_some() {
                        #[cfg(test)]
                        if self.take_inject(FinishSite::CompleteFinish) {
                            return Err(SemanticRefusal::Unavailable);
                        }
                        let completed = self.finish_completed.as_ref().expect("checked just above");
                        lane.complete_collected_finish(completed, q)?;
                        drop(self.finish_completed.take());
                        #[cfg(test)]
                        if self.take_inject(FinishSite::MissingReceipt) {
                            return Err(SemanticRefusal::Unavailable);
                        }
                        return self
                            .finish_receipt
                            .take()
                            .map(JointCommitProgress::Published)
                            .ok_or(SemanticRefusal::Unavailable);
                    }
                    return Ok(JointCommitProgress::Pending); // Yield after each actual live publication.
                }
                Ok(Step::Yield) => return Ok(JointCommitProgress::Pending),
                Ok(Step::Continue) => {}
                Err(reason) => {
                    let retryable = reason == SemanticRefusal::ProviderStorage
                        && matches!(
                            self.phase,
                            Some(Phase::FinishStopReady(_))
                                | Some(Phase::FinishStopReport {
                                    pending: PendingQReport {
                                        resolution: PendingQResolution::Resolved,
                                        ..
                                    },
                                    ..
                                })
                                | Some(Phase::PendingQ {
                                    pending: PendingQReport {
                                        resolution: PendingQResolution::Resolved,
                                        ..
                                    },
                                    ..
                                })
                        );
                    if !retryable {
                        self.latch_step(reason);
                    }
                    return Err(reason);
                }
            }
        }
        Ok(JointCommitProgress::Pending)
    }

    /// Resolve this live Capture's pending originals at actual Q, then transfer
    /// the retained report once. A refused receiver retries only that transfer.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)] // Preserve disjoint original owners, Q and explicit work.
    pub(crate) fn resolve_pending_h0_at_q_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        if !budget.available() {
            return Ok(JointServiceProgress::Pending);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if !q.matches_owner(&self.producers, discovery)
            || self
                .grant
                .as_ref()
                .is_some_and(|grant| !q.matches_retained_grant(grant))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        // Strict: an original with nothing left to expire is refused here,
        // exactly as before; only Finish falls back to its ordinary tick.
        self.resolve_checked_pending_h0_at_q(lane, coordinator, io, q, discovery, budget)?
            .ok_or(SemanticRefusal::ProviderStorage)
    }

    /// Reuse the actual original resolution after the caller's Q/grant guard.
    /// Every report/expiry still checks the same Raw, ledger and Capture.
    /// `Ok(None)`: the Capture validated this AwaitH0 original and found no
    /// call of it still waiting at Q. Nothing was reserved, expired or
    /// latched, and the phase is unchanged.
    #[allow(clippy::too_many_arguments)] // Keep disjoint owners and their shared work budget borrowed.
    fn resolve_checked_pending_h0_at_q<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        budget: &mut JointWorkBudget,
    ) -> Result<Option<JointServiceProgress>, SemanticRefusal> {
        // A pending report refusal latches at its site: this branch also
        // serves the standalone pending-Q entry, which has no wrapper.
        if matches!(self.phase, Some(Phase::PendingQ { .. })) {
            #[cfg(test)]
            if self.take_inject(FinishSite::PendingReport) {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            let Some(Phase::PendingQ { original, .. }) = self.phase.as_ref() else {
                unreachable!("matched just above");
            };
            if original
                .raw
                .validate_pending_finish_report(
                    coordinator.joint_capture().adapter(),
                    &self.producers,
                    discovery,
                    q,
                )
                .is_err()
            {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            #[cfg(test)]
            if self.take_inject(FinishSite::PendingPhase) {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            let Some(phase) = self.phase.take() else {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            };
            let (phase, result) = self.merge_pending_q_phase(phase, lane, coordinator, budget);
            self.phase = Some(phase);
            if let Err(reason) = result {
                if reason != SemanticRefusal::ProviderStorage {
                    self.state = RunState::DispositionRequired(reason);
                }
                return Err(reason);
            }
            return Ok(Some(JointServiceProgress::Pending));
        }
        let Some(Phase::AwaitH0(original)) = self.phase.as_ref() else {
            return Err(SemanticRefusal::Unavailable);
        };
        original
            .raw
            .validate_pending_finish(
                coordinator.joint_capture().adapter(),
                &self.producers,
                discovery,
                q,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if original
            .reports
            .as_ref()
            .is_none_or(|reports| reports.refused.is_some())
        {
            return Err(SemanticRefusal::Unavailable);
        }
        let Some(bytes) = io.pending_h0_at_q_storage_bytes(
            lane,
            &original.raw,
            coordinator.joint_capture().adapter(),
            q,
            discovery,
        )?
        else {
            return Ok(None);
        };
        if bytes == 0 {
            return Err(SemanticRefusal::ProviderStorage);
        }
        let storage = coordinator
            .registry()
            .semantic_storage_reserver()
            .reserve(bytes)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        let phase = self.phase.take().ok_or(SemanticRefusal::Unavailable)?;
        let Phase::AwaitH0(mut original) = phase else {
            self.phase = Some(phase);
            return Err(SemanticRefusal::Unavailable);
        };
        let mut pending = PendingQReport {
            report: TickReport::default(),
            resolution: PendingQResolution::Attempted,
            bytes,
            _storage: storage,
        };
        budget.spend(1);
        let result = io.resolve_pending_h0_at_q(
            lane,
            &mut original.raw,
            coordinator.joint_capture().adapter(),
            q,
            discovery,
            &mut pending.report,
        );
        let result = result.and_then(|()| {
            original
                .raw
                .matches_pending_finish_report(&pending.report)
                .then_some(())
                .ok_or(SemanticRefusal::Unavailable)
        });
        if result.is_ok() {
            pending.resolution = PendingQResolution::Resolved;
        }
        // Retain even a refused callback's partially produced report. It must
        // never be silently dropped or cause another expiry attempt.
        self.phase = Some(Phase::PendingQ { original, pending });
        if let Err(reason) = result {
            self.state = RunState::DispositionRequired(reason);
            return Err(reason);
        }
        if budget.available() {
            let phase = self.phase.take().ok_or(SemanticRefusal::Unavailable)?;
            let (phase, result) = self.merge_pending_q_phase(phase, lane, coordinator, budget);
            self.phase = Some(phase);
            if let Err(reason) = result {
                if reason != SemanticRefusal::ProviderStorage {
                    self.state = RunState::DispositionRequired(reason);
                }
                return Err(reason);
            }
        }
        Ok(Some(JointServiceProgress::Pending))
    }

    fn merge_pending_q_phase(
        &mut self,
        phase: Phase,
        lane: &AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        let Phase::PendingQ {
            mut original,
            mut pending,
        } = phase
        else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        if !matches!(pending.resolution, PendingQResolution::Resolved) || pending.bytes == 0 {
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if original
            .raw
            .validate_collected_report_owner(coordinator.joint_capture().adapter(), &self.producers)
            .is_err()
            || !original.raw.matches_pending_finish_report(&pending.report)
        {
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if !budget.available() {
            return (Phase::PendingQ { original, pending }, Ok(Step::Yield));
        }
        budget.spend(1);
        #[cfg(test)]
        if self.refuse_pending_q_merge_once {
            self.refuse_pending_q_merge_once = false;
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::ProviderStorage),
            );
        }
        let before = original.h0_accumulated();
        let result = original
            .reports
            .as_mut()
            .ok_or(SemanticRefusal::Unavailable)
            .and_then(|reports| reports.merge_pending_q(lane.domain(), &mut pending.report));
        let complete = match result {
            Ok(complete) => complete,
            Err(reason) => return (Phase::PendingQ { original, pending }, Err(reason)),
        };
        drop(pending); // Dropped incoming buffers precede their exact lease refund.
        if !complete {
            // The increment path is unreachable-in-practice: a PendingQ merge
            // with anything pending always appends (the Q resolve expires all
            // quantum waiters into outcomes), so reaching here needs an empty
            // yet incomplete pending report, i.e. origin-less awaitings, which
            // collected ticks cannot produce (unpositioned records never enter
            // awaiting; the machine is single-flight with empty awaiting at
            // transaction start). Sixteen via PendingQ alone is structurally
            // impossible (one merge per PendingQ phase, then leave). Keep the
            // note call: its reset on a progressing PendingQ merge matters to
            // the shared count. On the unreachable trip, never refuse the
            // lane; AwaitH0's ticks or its own guard trip expire and publish.
            if original.note_h0_merge(before, false, false, false) {
                original.h0_guard_trip = Some("h0_no_progress_no_job_no_hold_expired");
            }
            return (Phase::AwaitH0(original), Ok(Step::Yield));
        }
        let Some(batch) = original
            .reports
            .as_mut()
            .and_then(|reports| reports.batch.take())
        else {
            return (Phase::AwaitH0(original), Err(SemanticRefusal::Unavailable));
        };
        coordinator.stage_semantic_batch(batch);
        (Phase::Preparing(original), Ok(Step::Continue))
    }

    pub(crate) fn poll_commit_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.poll_commit_with_io_and_acquisition(lane, coordinator, io, budget, None)
    }

    pub(crate) fn poll_commit_with_io_and_acquisition<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.validate_owner(lane, coordinator, io)?;
        if matches!(self.demand, Some(Demand::Published(_))) {
            return Ok(self.take_published());
        }
        if self.demand.is_none() {
            return Ok(JointCommitProgress::Pending);
        }
        self.service_with_io_and_acquisition(
            lane,
            coordinator,
            io,
            JointServiceMode::Running,
            budget,
            acquisition,
        )?;
        Ok(self.take_published())
    }

    fn take_published(&mut self) -> JointCommitProgress {
        if !matches!(self.demand, Some(Demand::Published(_))) {
            return JointCommitProgress::Pending;
        }
        let Some(Demand::Published(receipt)) = self.demand.take() else {
            unreachable!()
        };
        JointCommitProgress::Published(receipt)
    }

    pub(crate) fn service_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.service_with_io_and_acquisition(lane, coordinator, io, mode, budget, None)
    }
}

/// Drain the kernel EVENTS ring into the lane's staging queue ahead of
/// collection, on every service whatever the seal state. Collection
/// consumes the queue first, so a seal awaiting future input or a
/// binding no longer wedges the ring behind it. Bounded by the live
/// poll quantum with one action reserved for the phase advance; a
/// queue stopped at its bounds with the ring still holding records
/// stages the named saturation gap (identical gaps aggregate by
/// repeats) instead of losing anything silently.
fn stage_events_ahead<I: JointMachineIo>(
    io: &mut I,
    lane: &mut AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    budget: &mut JointWorkBudget,
    stop: Option<usize>,
) -> usize {
    if !budget.available() || budget.remaining_actions <= 1 {
        return 0;
    }
    let quantum = (budget.remaining_actions - 1).min(crate::events::LIVE_POLL_QUANTUM);
    let outcome = io.stage_events(lane, quantum, stop);
    budget.spend(outcome.staged);
    if outcome.saturated {
        coordinator.note_scope_gap(
            EVENTS_STAGE_SATURATED_SUBJECT.to_string(),
            EVENTS_STAGE_SATURATED_REASON.to_string(),
        );
    }
    outcome.staged
}

impl LiveJointMachine {
    pub(crate) fn service_with_io_and_acquisition<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        _mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.validate_owner(lane, coordinator, io)?;
        if self.finish.is_some()
            || lane.exit_retained
            || lane.live.as_ref().is_some_and(|live| live.gated)
        {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if lane.test_gated {
            return Err(SemanticRefusal::Unavailable);
        }
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if stage_events_ahead(io, lane, coordinator, budget, None) > 0 {
            // Conservative: staged events may feed new absence inputs, so
            // the next Idle poll re-scans instead of trusting the flag.
            self.absence_done = false;
        }
        // Production v0.5.0 installs this machine with no journal producer.
        // Service its own DISCOVERY even while a raw/audited original waits,
        // leaving linked Joint's records and every Finish-Q bound untouched.
        // Reserve one action so one-credit calls still advance their phase.
        if !self.producers.journal_linked() && budget.available() && budget.remaining_actions > 1 {
            let work = (budget.remaining_actions - 1)
                .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM);
            match io.service_unlinked_discovery(lane, work, budget.deadline) {
                Ok(records) if records <= work => {
                    budget.spend(records);
                    if records > 0 {
                        // Conservative: discovery may map new absence
                        // targets (see above).
                        self.absence_done = false;
                    }
                }
                _ => {
                    self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                    return Err(SemanticRefusal::Unavailable);
                }
            }
        }
        while budget.available() {
            let phase = self.phase.take().expect("one original machine phase");
            let (phase, result) = self.advance(
                phase,
                lane,
                coordinator,
                io,
                budget,
                None,
                reborrow_acquisition(&mut acquisition),
            );
            self.phase = Some(phase);
            match result {
                Ok(Step::Continue) => {}
                Ok(Step::Yield) => return Ok(JointServiceProgress::Pending),
                Ok(Step::Published) => return Ok(JointServiceProgress::Published),
                Err(reason) => {
                    // This exact produced report remains the retry input.
                    // Other failed phases keep their existing disposition gate.
                    if reason != SemanticRefusal::ProviderStorage
                        || !matches!(
                            self.phase,
                            Some(Phase::PendingQ {
                                pending: PendingQReport {
                                    resolution: PendingQResolution::Resolved,
                                    ..
                                },
                                ..
                            })
                        )
                    {
                        self.latch_step(reason);
                        self.rearm_eligible = self.running_rearm_shape(reason);
                    }
                    return Err(reason);
                }
            }
        }
        Ok(JointServiceProgress::Pending)
    }

    fn validate_owner<I: JointMachineIo>(
        &self,
        lane: &AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
        io: &I,
    ) -> Result<(), SemanticRefusal> {
        if !self.producers.same_producers(io.producers())
            || lane.domain() != self.producers.native_domain()
            || !lane.is_live()
            || lane.is_finished()
            || self
                .ledger
                .as_ref()
                .is_some_and(|ledger| !ledger.matches_owner(coordinator.joint_capture()))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(())
    }

    /// Count one pre-grant linked close under its reason. Callers
    /// gate on pre-grant + linked; the only production effect is the
    /// increment.
    fn note_pregrant_close(&mut self, reason: PregrantCloseReason) {
        let counts = &mut self.pregrant_close_counts;
        match reason {
            PregrantCloseReason::Timeout => counts.timeout = counts.timeout.saturating_add(1),
            PregrantCloseReason::RawCapacity => {
                counts.raw_capacity = counts.raw_capacity.saturating_add(1);
            }
            PregrantCloseReason::MaxPending => {
                counts.max_pending = counts.max_pending.saturating_add(1);
            }
            PregrantCloseReason::Q => counts.q = counts.q.saturating_add(1),
            PregrantCloseReason::Request => counts.request = counts.request.saturating_add(1),
            PregrantCloseReason::Custody => counts.custody = counts.custody.saturating_add(1),
            PregrantCloseReason::BeginTable => {
                counts.begin_table = counts.begin_table.saturating_add(1);
            }
            PregrantCloseReason::NoHold => counts.no_hold = counts.no_hold.saturating_add(1),
        }
    }

    /// The diagnostic pre-grant close-reason counts (F4).
    #[cfg(test)]
    pub(crate) fn pregrant_close_counts_for_test(&self) -> PregrantCloseCounts {
        self.pregrant_close_counts
    }

    #[cfg(test)]
    pub(crate) fn retained_drain_grant_for_test(&self) -> Option<&SessionDrainGrant> {
        self.grant.as_ref()
    }

    /// Arm a one-shot fault at a real Finish `Err` site (latch tests).
    #[cfg(test)]
    pub(crate) fn inject_finish_site_for_test(&mut self, site: FinishSite) {
        self.inject = Some(site);
    }

    /// Take an armed fault once. Each injection fires a single time so the
    /// next poll observes the latched first reason, not a fresh fault.
    #[cfg(test)]
    fn take_inject(&mut self, site: FinishSite) -> bool {
        if self.inject == Some(site) {
            self.inject = None;
            true
        } else {
            false
        }
    }

    /// Last Q address observed by Finish discovery service (Q-box test).
    #[cfg(test)]
    pub(crate) fn finish_q_addr_for_test() -> usize {
        FINISH_Q_ADDR.with(|addr| addr.get())
    }

    #[cfg(test)]
    pub(crate) fn finish_stop_ready_for_test(&self) -> bool {
        matches!(self.phase, Some(Phase::FinishStopReady(_)))
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_q_for_test(&self) -> Option<&CollectedFinishQ> {
        self.finish.as_ref()?.q.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_report_for_test(&self) -> Option<(&TickReport, usize)> {
        let Phase::FinishStopReport { pending, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some((&pending.report, pending.bytes))
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_disposition_for_test(&self) -> Option<&DisposedJointQuantum> {
        self.finish_disposed.as_ref()
    }

    /// Borrow the retained genuine completion, if the Finish published
    /// one (a CompleteFinish-injection test presents it to another lane).
    #[cfg(test)]
    pub(crate) fn retained_finish_completed_for_test(&self) -> Option<&CompletedJointFinish> {
        self.finish_completed.as_ref()
    }

    /// Refusal-only hook has no receiver to affect until real output exists.
    #[cfg(test)]
    pub(crate) fn reference_refuse_finish_q_merge_once(&mut self) {
        self.refuse_finish_q_merge_once = true;
    }

    /// Borrow the actual receiver-owned report and its retained lease size.
    #[cfg(test)]
    pub(crate) fn retained_pending_q_report_for_test(&self) -> Option<(&TickReport, usize)> {
        let Phase::PendingQ { pending, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some((&pending.report, pending.bytes))
    }

    /// Refusal only, consumed after actual output and lease are retained.
    #[cfg(test)]
    pub(crate) fn reference_refuse_pending_q_merge_once(&mut self) {
        self.refuse_pending_q_merge_once = true;
    }

    #[cfg(test)]
    pub(crate) fn retained_raw_for_test(&self) -> Option<&RawJointQuantum> {
        match self.phase.as_ref()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::PendingQ {
                original: value, ..
            }
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::FinishStopReport {
                original: value, ..
            }
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value)
            | Phase::BindingKeys {
                original: value, ..
            } => Some(&value.raw),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn retained_original_for_test(&self) -> Option<RawQuantumIdentity> {
        self.retained_raw_for_test()
            .map(RawJointQuantum::h0_identity)
            .or_else(|| match self.phase.as_ref()? {
                Phase::Claiming { identity, .. }
                | Phase::InstallingClosure { identity, .. }
                | Phase::Births { identity, .. }
                | Phase::Staging { identity, .. }
                | Phase::Auditing { identity, .. }
                | Phase::Negative { identity, .. }
                | Phase::Audited { identity, .. }
                | Phase::PublishedLossPoll { identity, .. } => Some(*identity),
                _ => None,
            })
    }

    #[cfg(test)]
    pub(crate) fn retained_consumer_progress_for_test(&self) -> Option<(usize, usize, usize)> {
        let Phase::Audited {
            frame: Some(frame), ..
        } = self.phase.as_ref()?
        else {
            return None;
        };
        Some(frame.consumer_progress_for_test())
    }

    /// The phase a latched machine holds, as a finite label for the
    /// stop gap (no identities or payloads). `None` while runnable.
    pub(crate) fn latched_phase_label(&self) -> Option<&'static str> {
        if !matches!(self.state, RunState::DispositionRequired(_)) {
            return None;
        }
        Some(match self.phase.as_ref()? {
            Phase::Idle => "Idle",
            Phase::Voiding => "Voiding",
            Phase::VoidingStaged => "VoidingStaged",
            Phase::Collecting(_) => "Collecting",
            Phase::Binding(_) => "Binding",
            Phase::AwaitH0(_) => "AwaitH0",
            Phase::PendingQ { .. } => "PendingReport",
            Phase::Preparing(_) => "Preparing",
            Phase::FinishStopReady(_) => "FinishStopReady",
            Phase::FinishStopReport { .. } => "FinishStopReport",
            Phase::PreparationAttempted(_) => "PreparationAttempted",
            Phase::PreparingAdmissions(_) => "PreparingAdmissions",
            Phase::BindingKeys { .. } => "BindingKeys",
            Phase::Ingesting(_) => "Ingesting",
            Phase::StagingNegative(_) => "StagingNegative",
            Phase::Claiming { .. } => "Claiming",
            Phase::InstallingClosure { .. } => "InstallingClosure",
            Phase::Births { .. } => "Births",
            Phase::Staging { .. } => "Staging",
            Phase::Auditing { .. } => "Auditing",
            Phase::Negative { .. } => "Negative",
            Phase::Audited { .. } => "Audited",
            Phase::PublishedLossPoll { .. } => "PublishedLossPoll",
        })
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_snapshot_for_test(
        &self,
    ) -> (&'static str, &'static str, Option<(usize, usize)>, u64) {
        let (phase, original) = match self.phase.as_ref() {
            None => ("NoPhase", None),
            Some(Phase::Idle) => ("Idle", None),
            Some(Phase::Voiding) => ("Voiding", None),
            Some(Phase::VoidingStaged) => ("VoidingStaged", None),
            Some(Phase::Collecting(value)) => ("Collecting", Some(value)),
            Some(Phase::Binding(value)) => ("Binding", Some(value)),
            Some(Phase::AwaitH0(value)) => ("AwaitH0", Some(value)),
            Some(Phase::PendingQ { original, .. }) => ("PendingQReport", Some(original)),
            Some(Phase::Preparing(value)) => ("Preparing", Some(value)),
            Some(Phase::FinishStopReady(value)) => ("FinishStopReady", Some(value)),
            Some(Phase::FinishStopReport { original, .. }) => ("FinishStopReport", Some(original)),
            Some(Phase::PreparationAttempted(value)) => ("PreparationAttempted", Some(value)),
            Some(Phase::PreparingAdmissions(value)) => ("PreparingAdmissions", Some(value)),
            Some(Phase::BindingKeys { original, .. }) => ("BindingKeys", Some(original)),
            Some(Phase::Ingesting(value)) => ("Ingesting", Some(value)),
            Some(Phase::StagingNegative(value)) => ("StagingNegative", Some(value)),
            Some(Phase::Claiming { .. }) => ("Claiming", None),
            Some(Phase::InstallingClosure { .. }) => ("InstallingClosure", None),
            Some(Phase::Births { .. }) => ("Births", None),
            Some(Phase::Staging { .. }) => ("Staging", None),
            Some(Phase::Auditing { .. }) => ("Auditing", None),
            Some(Phase::Negative { .. }) => ("Negative", None),
            Some(Phase::Audited { .. }) => ("Audited", None),
            Some(Phase::PublishedLossPoll { .. }) => ("PublishedLossPoll", None),
        };
        let demand = match self.demand {
            None => "None",
            Some(Demand::Requested { .. }) => "Requested",
            Some(Demand::Bound { .. }) => "Bound",
            Some(Demand::Published(_)) => "Published",
        };
        (
            phase,
            demand,
            original.map(|value| (value.attempted, value.raw.pending_h0_records())),
            self.prepared_base,
        )
    }

    /// Staging diagnosis, if Staging refused.
    #[cfg(test)]
    pub(crate) fn staging_detail_for_test(&self) -> Option<StagingDetail> {
        self.staging_detail
    }

    /// The no-progress guard trip cause for the current transaction, if the
    /// bound expired a true stall (waiters disclosed as unobserved, joined
    /// outcomes kept, transaction published).
    #[cfg(test)]
    pub(crate) fn h0_guard_trip_for_test(&self) -> Option<&'static str> {
        match self.phase.as_ref()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value) => value.h0_guard_trip,
            Phase::PendingQ { original, .. }
            | Phase::FinishStopReport { original, .. }
            | Phase::BindingKeys { original, .. } => original.h0_guard_trip,
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_audit_for_test(&self) -> Option<JointAuditDiagnostic> {
        use crate::semantics_objects::journal::H3DispositionEvidence;
        let Phase::Audited {
            frame: Some(frame), ..
        } = self.phase.as_ref()?
        else {
            return None;
        };
        let (h3, bound, pending) = match frame.audit_for_test().h3_for_test() {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => ("Clean", Some(*staged_max), *pending_floor),
            H3DispositionEvidence::StagedLoss { barrier } => ("StagedLoss", Some(*barrier), None),
            H3DispositionEvidence::Exhausted => ("Exhausted", None, None),
        };
        Some((
            frame.failure_for_test().map(|failure| failure.gap),
            h3,
            bound,
            pending,
            if frame.active_seal_for_test().is_some() {
                "ActiveSuccess"
            } else {
                "NoActiveSuccess"
            },
        ))
    }

    #[cfg(test)]
    pub(crate) fn retained_h0_for_test(
        &self,
    ) -> Option<(&[TickOutcome], &[CurrentPartitionReceipt])> {
        let original = match self.phase.as_ref()? {
            Phase::AwaitH0(original) | Phase::PendingQ { original, .. } => original,
            _ => return None,
        };
        let batch = original.reports.as_ref()?.batch.as_ref()?;
        Some((&batch.outcomes, &batch.current))
    }

    #[cfg(test)]
    pub(crate) fn report_preparation_pending_for_test(&self) -> bool {
        matches!(self.phase, Some(Phase::Binding(_)))
    }

    #[cfg(test)]
    pub(crate) fn retained_negative_for_test(&self) -> Option<&RawDisposition> {
        let Phase::Negative { original, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some(original)
    }

    #[cfg(test)]
    pub(crate) fn retained_births_for_test(&self) -> &RetainedJointBirths {
        &self.births
    }

    /// Test-only read of the Idle absence-scan episode state: whether the
    /// scan completed, its sampled admission revision and required-target
    /// count, and its resume cursors. Admission twins assert the completed
    /// flag clears and the cursors restart when a caller is admitted
    /// between polls; pacing twins assert they keep skipping when inputs
    /// stand. Never authority.
    #[cfg(test)]
    pub(crate) fn absence_episode_for_test(
        &self,
    ) -> (
        bool,
        u64,
        usize,
        usize,
        Option<crate::discovery::identity::PinnedObjectId>,
        usize,
    ) {
        (
            self.absence_done,
            self.absence_revision,
            self.absence_required,
            self.absence_binding,
            self.absence_after,
            self.absence_entry,
        )
    }

    #[cfg(test)]
    pub(crate) fn next_absence_allocation_for_test(
        &self,
        lane: &AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> Option<(usize, usize, usize)> {
        let binding = coordinator.joint_absence_binding(self.absence_binding)?;
        let (object, _) = match self.absence_after {
            Some(after) => lane
                .subset()
                .required()
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                .next(),
            None => lane.subset().required().iter().next(),
        }?;
        if self
            .births
            .contains_subject(binding, lane.subset().pins(), *object)
        {
            return None;
        }
        let nested = lane
            .subset()
            .pins()
            .retained_target_copy_allocation_charge(*object)?;
        self.births.next_allocation_for_test(nested)
    }

    #[cfg(test)]
    pub(crate) fn retained_storage_for_test(&self) -> usize {
        assert!(
            matches!(self.phase, Some(Phase::Idle)),
            "this observer measures the actual idle machine and birth leases"
        );
        size_of::<Self>() + self.births.retained_storage_for_test()
    }
}

enum Step {
    Continue,
    Yield,
    Published,
}

// Returning the actual owned phase on every error prevents a failed callback
// from dropping Raw/H8/report/frame custody or replaying its earlier phase.
macro_rules! retain_on_refusal {
    ($phase:expr, $result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => return ($phase, Err(SemanticRefusal::Unavailable)),
        }
    };
}

impl LiveJointMachine {
    fn advance_finish_stop<I: JointMachineIo>(
        &mut self,
        phase: Phase,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        let Some(q) = q else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        let phase = match phase {
            Phase::FinishStopReady(mut original) => {
                if coordinator.collected_finish_discovery_pending(0) {
                    return (
                        Phase::FinishStopReady(original),
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                let bytes = match io.finish_h0_storage_bytes(
                    lane,
                    &original.raw,
                    coordinator.joint_capture().adapter(),
                    q,
                ) {
                    Ok(bytes) if bytes != 0 => bytes,
                    Ok(_) => {
                        return (
                            Phase::FinishStopReady(original),
                            Err(SemanticRefusal::ProviderStorage),
                        );
                    }
                    Err(reason) => return (Phase::FinishStopReady(original), Err(reason)),
                };
                let storage = match coordinator
                    .registry()
                    .semantic_storage_reserver()
                    .reserve(bytes)
                {
                    Ok(storage) => storage,
                    Err(_) => {
                        return (
                            Phase::FinishStopReady(original),
                            Err(SemanticRefusal::ProviderStorage),
                        );
                    }
                };
                if let Err(reason) = coordinator.reserve_collected_stop_union(&original.raw) {
                    return (Phase::FinishStopReady(original), Err(reason));
                }
                let mut pending = PendingQReport {
                    report: TickReport::default(),
                    resolution: PendingQResolution::Attempted,
                    bytes,
                    _storage: storage,
                };
                budget.spend(1);
                let result = io
                    .finish_h0_at_q(lane, coordinator, &mut original.raw, q, &mut pending.report)
                    .and_then(|()| {
                        original
                            .raw
                            .matches_final_stop_report(&pending.report)
                            .then_some(())
                            .ok_or(SemanticRefusal::Unavailable)
                    });
                if result.is_ok() {
                    pending.resolution = PendingQResolution::Resolved;
                }
                let retained = Phase::FinishStopReport { original, pending };
                if let Err(reason) = result {
                    return (retained, Err(reason));
                }
                retained
            }
            other => other,
        };
        let Phase::FinishStopReport {
            mut original,
            mut pending,
        } = phase
        else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        if !matches!(pending.resolution, PendingQResolution::Resolved)
            || !original.raw.matches_final_stop_report(&pending.report)
        {
            return (
                Phase::FinishStopReport { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if !budget.available() {
            return (
                Phase::FinishStopReport { original, pending },
                Ok(Step::Yield),
            );
        }
        budget.spend(1);
        #[cfg(test)]
        if self.refuse_finish_q_merge_once {
            self.refuse_finish_q_merge_once = false;
            return (
                Phase::FinishStopReport { original, pending },
                Err(SemanticRefusal::ProviderStorage),
            );
        }
        if let Err(reason) =
            coordinator.merge_collected_stop_report(&mut original.raw, &mut pending.report)
        {
            return (Phase::FinishStopReport { original, pending }, Err(reason));
        }
        self.finish_original = Some(original.raw.h0_identity());
        drop(pending); // Both incoming buffers have dropped before the allowance refunds.
        (Phase::PreparingAdmissions(original), Ok(Step::Continue))
    }

    #[allow(clippy::too_many_arguments)] // Disjoint canonical owners plus one finite shared budget.
    #[allow(clippy::result_large_err)] // Native callbacks return the original proof/frame without allocating.
    #[allow(clippy::too_many_arguments)] // The acquisition handle joins the existing borrowed authority set.
    fn advance<I: JointMachineIo>(
        &mut self,
        phase: Phase,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        if !matches!(phase, Phase::Idle) {
            // A non-Idle poll ends any Idle episode: the next Idle
            // episode re-scans absence from scratch (new births,
            // bindings, targets or scopes may have arrived outside Idle).
            self.absence_done = false;
        }
        match phase {
            phase @ (Phase::FinishStopReady(_) | Phase::FinishStopReport { .. }) => {
                self.advance_finish_stop(phase, lane, coordinator, io, budget, q)
            }
            phase @ Phase::PendingQ { .. } => {
                self.merge_pending_q_phase(phase, lane, coordinator, budget)
            }
            Phase::Idle => {
                let reserve = coordinator.registry().semantic_storage_reserver();
                // A direct binder can admit between Idle polls without
                // staging EVENTS or entering a non-Idle phase. Any move in
                // the admission revision or required-target count since the
                // last Idle poll invalidates the completed flag and restarts
                // a partial scan from scratch, so the new caller is examined
                // before collection. Unchanged inputs keep skipping.
                let cur_revision = coordinator.semantic_absence_revision();
                let cur_required = lane.subset().required().len();
                let inputs_moved =
                    cur_revision != self.absence_revision || cur_required != self.absence_required;
                if inputs_moved {
                    self.absence_done = false;
                    self.absence_binding = 0;
                    self.absence_after = None;
                    self.absence_entry = 0;
                }
                self.absence_revision = cur_revision;
                self.absence_required = cur_required;
                // No collection, binder or New can precede this scan. One
                // accepted current image is paired with one real attached
                // target per action; no Mapped-only selector/cross-product.
                // A sliced recovery that just completed continues its
                // pre-void visit below (void check, then collection on
                // the honest remainder) instead of restarting the
                // scan: the next visit scans normally. The skip never
                // skips new inputs: when the revision or required set
                // moved (an admission during the drain), the rescan
                // runs before any collection.
                let skip_absence = std::mem::take(&mut self.skip_absence_once) && !inputs_moved;
                // An Idle episode whose absence scan already completed
                // skips the re-scan and runs the void every poll.
                let scan_open =
                    !skip_absence && q.is_none() && self.grant.is_some() && !self.absence_done;
                if scan_open
                    && let Some((binding, adapter)) =
                        coordinator.joint_absence_parts(self.absence_binding)
                {
                    let target = match self.absence_after {
                        Some(after) => lane
                            .subset()
                            .required()
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                            .next(),
                        None => lane.subset().required().iter().next(),
                    }
                    .map(|(object, slots)| (*object, slots.first().copied()));
                    budget.spend(1);
                    let Some((object, slot)) = target else {
                        self.absence_binding += 1;
                        self.absence_after = None;
                        self.absence_entry = 0;
                        return (Phase::Idle, Ok(Step::Continue));
                    };
                    if !binding.scope_current() || binding.domain() != lane.domain() {
                        self.absence_after = Some(object);
                        self.absence_entry = 0;
                        return (Phase::Idle, Ok(Step::Continue));
                    }
                    // The retained table is inspected one entry per shared
                    // action. A budget-one retry resumes its exact position,
                    // rather than rescanning every prior witness/negative.
                    if let Some(matches) = self.births.subject_at(
                        self.absence_entry,
                        binding,
                        lane.subset().pins(),
                        object,
                    ) {
                        if matches {
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                        } else {
                            self.absence_entry += 1;
                        }
                        return (Phase::Idle, Ok(Step::Continue));
                    }
                    let Some(slot) = slot else {
                        return (
                            Phase::Idle,
                            Err(SemanticRefusal::Attachment(
                                AttachmentSite::JointAbsenceSlot,
                            )),
                        );
                    };
                    let Some(nested) = lane
                        .subset()
                        .pins()
                        .retained_target_copy_allocation_charge(object)
                    else {
                        return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
                    };
                    let Some(query_bytes) = io.absence_query_storage_bytes(lane, object, nested)
                    else {
                        return (Phase::Idle, Err(SemanticRefusal::ProviderStorage));
                    };
                    let slot_storage = match self.births.reserve_for(&reserve, nested) {
                        Ok(storage) => storage,
                        Err(()) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
                    };
                    let query_storage = match reserve.reserve(query_bytes) {
                        Ok(storage) => storage,
                        Err(_) => return (Phase::Idle, Err(SemanticRefusal::ProviderStorage)),
                    };
                    let acquired = io.acquire_absence(lane, binding, slot, adapter);
                    // Native maps/parsed paths/confirmation/watch temporaries
                    // have dropped. The returned negative's original watched
                    // copy remains covered by slot_storage's nested lease.
                    drop(query_storage);
                    match acquired {
                        Ok(negative) => {
                            if !negative.matches_binding_target(
                                binding,
                                lane.subset().pins(),
                                object,
                            ) || slot_storage.retain_absence(negative).is_err()
                            {
                                return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                            }
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                            return (Phase::Idle, Ok(Step::Yield));
                        }
                        Err(_) => {
                            // No absence authority was acquired. The actual
                            // later New may still choose only its real Exec
                            // path; this does not manufacture a negative.
                            self.absence_after = Some(object);
                            self.absence_entry = 0;
                            return (Phase::Idle, Ok(Step::Continue));
                        }
                    }
                } else if scan_open {
                    // The scan ran out of bindings: mark it complete for
                    // this Idle episode and reset the cursors for the next
                    // episode's fresh scan.
                    self.absence_done = true;
                    self.absence_binding = 0;
                    self.absence_after = None;
                    self.absence_entry = 0;
                }
                // A Joint fault never stops S1: a linked stream broken
                // while ingesting fences the consumed history and
                // re-syncs above it on this collect, refusing no key.
                // The void returns no seal failure, so it names its own
                // ending here; the break quantum's seal gap and the
                // fenced keys' later seals are disclosed separately.
                // A void the semantic pool cannot pay for yet is retried on
                // later running Idle ticks (it is idempotent and
                // all-or-nothing): the tick yields instead of refusing, so
                // a briefly short pool never takes the disposition gate.
                // The wait is bounded: the pool may be full of the very
                // custody the void would free, and collection waits behind
                // it, so after MAX_UNPAID_VOID_YIELDS consecutive yields
                // the void takes the named disposition path as before. A
                // finish keeps the refusal, so a stop never waits on the
                // pool.
                //
                // A started void with reservation sweep work holds the
                // machine in Phase::Voiding (at most 64 leaf units per
                // credit, INV-2), deferring the drop, gap disclosure and
                // collection below until the sweep completes. Small voids
                // finish inside the start and take the immediate path.
                if coordinator.joint_capture().void_cleanup_pending() {
                    return (Phase::Voiding, Ok(Step::Continue));
                }
                if self.producers.journal_linked() {
                    // The void runs sliced through resumable phases:
                    // the start only begins it, and sweep or recovery
                    // slices run in Phase::Voiding (progressing, not
                    // unpaid) before disposal and collection.
                    let started = match coordinator.joint_capture_mut().start_void_ingest_break() {
                        Ok(started) => {
                            self.unpaid_void_yields = 0;
                            started
                        }
                        Err(RawQuantumRefusal::Resource(_))
                            if q.is_none() && self.unpaid_void_yields < MAX_UNPAID_VOID_YIELDS =>
                        {
                            self.unpaid_void_yields += 1;
                            return (Phase::Idle, Ok(Step::Yield));
                        }
                        Err(_) => return (Phase::Idle, Err(SemanticRefusal::Unavailable)),
                    };
                    if started && coordinator.joint_capture().void_cleanup_pending() {
                        // The transition credit pays the stream void's
                        // synchronous start work; a begun scoped
                        // recovery charges exactly per entry in its
                        // slices, so it takes no credit here.
                        if !coordinator.joint_capture().scoped_recovery_pending() {
                            budget.spend(1);
                        }
                        return (Phase::Voiding, Ok(Step::Continue));
                    }
                    if started {
                        // An idle void strands staged-but-unreduced
                        // calls: a Joint feed's seal can wait
                        // (BoundNotReady) behind a long call from the
                        // same process that is still running, so its
                        // completed calls stay staged while the frame
                        // finishes normally — no failure, no floor.
                        // The void wipes their H8 and claims, and the
                        // next frame's fallback verification would
                        // trip over them, so dispose them as counted
                        // history, preserving their observed
                        // completions, in the resumable staged phase
                        // below (at most 64 leaf units per credit).
                        // A no-op unless calls were staged. Pinned by
                        // the held-call twin and the long-bucket twin.
                        // (A stashed pre-void outcome is instead
                        // retained as plain S1 with a counted gap and
                        // the lane continues; see the N1 twin.) A
                        // scoped void strands nothing more: the
                        // re-arm already discarded the stuck session,
                        // and healthy history survived the void
                        // itself. One that published inside its start
                        // files the void's gap here and collects
                        // without the staged phase; a sliced recovery
                        // takes the same skip at Voiding completion.
                        let scoped = matches!(
                            coordinator.joint_capture_mut().take_last_void_scope(),
                            Some(
                                crate::semantics_objects::journal::joint_driver::JointVoidScope::Scoped
                            )
                        );
                        if scoped {
                            coordinator.note_scope_gap(
                                crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                                format!(
                                    "joint_void_{}_history_loss",
                                    crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                                        .label()
                                ),
                            );
                            // Stream voids return no seal failure, so no
                            // delivery queues their reseed: queue the live
                            // Joint feeds the void ends here, so the Births
                            // phase re-arms them for one more birth.
                            coordinator.queue_reseed_for_joint_feeds();
                        } else {
                            coordinator.start_staged_disposal();
                            // Same reseed queue as the scoped path: the
                            // void ended feeds here too, and staged
                            // disposal does not re-arm them.
                            coordinator.queue_reseed_for_joint_feeds();
                            budget.spend(1);
                            return (Phase::VoidingStaged, Ok(Step::Continue));
                        }
                    }
                }
                // Recompute the collection allowance after recovery:
                // the void above spent from this same budget, so a
                // pre-recovery allowance is stale. A tick with no
                // budget left yields before I/O; collection resumes
                // next tick.
                let work = budget.remaining_actions.min(MAX_PENDING);
                if work == 0 {
                    return (Phase::Idle, Ok(Step::Yield));
                }
                let collected = match q {
                    Some(q) => io.collect_raw_at_q(
                        lane,
                        coordinator.joint_capture_mut().adapter_mut(),
                        &reserve,
                        q,
                        RAW_CAPACITY,
                        work,
                    ),
                    None => io.collect_raw(
                        lane,
                        coordinator.joint_capture_mut().adapter_mut(),
                        &reserve,
                        RAW_CAPACITY,
                        work,
                    ),
                };
                let (raw, poll) = retain_on_refusal!(Phase::Idle, collected);
                let poll = poll.expect("positive initial work actually polls the original cursor");
                budget.spend(poll.attempted.max(1));
                let Some(ledger) = raw.ledger_binding() else {
                    return (
                        Phase::Collecting(Collected {
                            raw,
                            attempted: poll.attempted,
                            poll,
                            reports: None,
                            request_pulled: false,
                            h0_idle_passes: 0,
                            h0_guard_trip: None,
                            pregrant_first_poll: Some(Instant::now()),
                        }),
                        Err(SemanticRefusal::Unavailable),
                    );
                };
                self.ledger = Some(ledger);
                (
                    Phase::Collecting(Collected {
                        raw,
                        attempted: poll.attempted,
                        poll,
                        reports: None,
                        request_pulled: false,
                        h0_idle_passes: 0,
                        h0_guard_trip: None,
                        pregrant_first_poll: Some(Instant::now()),
                    }),
                    Ok(Step::Continue),
                )
            }
            Phase::Voiding => {
                // One resumable void credit: at most 64 leaf units of
                // slot/link sweep, debiting one action — or one scoped
                // recovery slice, debiting exactly what it drove (per
                // entry, like the bounded seam, so collection behind
                // it sees the honest remainder; an empty completion
                // spends nothing but still needs the live budget).
                // Collection and publication stay deferred until the
                // sweep completes and the owner publishes the fenced
                // void. Shared by running and Finish (both arrive here
                // from Idle).
                if !budget.available() {
                    return (Phase::Voiding, Ok(Step::Yield));
                }
                let scoped = coordinator.joint_capture().scoped_recovery_pending();
                let units = if scoped {
                    budget.remaining_actions.min(64)
                } else {
                    64
                };
                let (done, spent) = coordinator.joint_capture_mut().poll_void_cleanup(units);
                budget.spend(if scoped { spent } else { 1 });
                if !done {
                    return (Phase::Voiding, Ok(Step::Continue));
                }
                // Sweep/recovery complete: the owner published the
                // fenced void. A scoped void strands nothing more
                // (the re-arm already discarded the stuck session),
                // so it files the void's gap and returns to Idle to
                // collect, skipping the staged phase; a stream void
                // starts the resumable staged disposal below,
                // retaining the failure and exact per-feed reduction
                // state while deferring gap disclosure and collection
                // until disposal completes, then back to Idle to
                // collect above the fence. Pinned by the held-call
                // twin and the long-bucket twin.
                let scoped = matches!(
                    coordinator.joint_capture_mut().take_last_void_scope(),
                    Some(crate::semantics_objects::journal::joint_driver::JointVoidScope::Scoped)
                );
                if scoped {
                    coordinator.note_scope_gap(
                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                        format!(
                            "joint_void_{}_history_loss",
                            crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                                .label()
                        ),
                    );
                    // Stream voids return no seal failure, so no
                    // delivery queues their reseed: queue the live
                    // Joint feeds the void ends here, so the Births
                    // phase re-arms them for one more birth. Same call
                    // as the synchronous Idle completion above; a void
                    // completes in exactly one of the two places.
                    coordinator.queue_reseed_for_joint_feeds();
                    self.skip_absence_once = true;
                    return (Phase::Idle, Ok(Step::Continue));
                }
                coordinator.start_staged_disposal();
                // Same reseed queue as the scoped path, before staged
                // disposal drains: the void ended feeds here, and the
                // disposal never re-arms them.
                coordinator.queue_reseed_for_joint_feeds();
                (Phase::VoidingStaged, Ok(Step::Continue))
            }
            Phase::VoidingStaged => {
                // One resumable disposal credit: at most 64 leaf units
                // of feed visits, staged heads and link walks, debiting
                // one action. The published fenced failure and per-feed
                // reduction state stay retained; collection and gap
                // disclosure wait until disposal completes. Shared by
                // running and Finish (both arrive here from Voiding or
                // Idle's immediate path).
                if !budget.available() {
                    return (Phase::VoidingStaged, Ok(Step::Yield));
                }
                let (done, _spent) = coordinator.poll_staged_disposal(64);
                budget.spend(1);
                if !done {
                    return (Phase::VoidingStaged, Ok(Step::Continue));
                }
                coordinator.note_scope_gap(
                    crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                    format!(
                        "joint_void_{}_history_loss",
                        crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP
                            .label()
                    ),
                );
                (Phase::Idle, Ok(Step::Continue))
            }
            Phase::Collecting(mut original) => {
                // The H0 leaf accepts at most MAX_PENDING ordinary records.
                // Total wire capacity and actual ordinary/H0 room are
                // independent. BEGIN-only prefixes may cross wire1024.
                // While reservations outside this quantum share the
                // ledger's table, a backlog closes at the table's room: its
                // later records wait on the wire for the next quantum,
                // never refused for want of a reservation.
                let shared_full = original
                    .raw
                    .shared_intake_room(coordinator.joint_capture().ledger())
                    == Some(0);
                if !original.poll.backlog
                    || original.attempted >= RAW_CAPACITY
                    || original.raw.pending_h0_records() >= MAX_PENDING
                    || shared_full
                {
                    let failed = retain_on_refusal!(
                        Phase::Collecting(original),
                        original.raw.h0_input(lane.domain(), MAX_PENDING)
                    )
                    .1;
                    let requested =
                        q.is_some() || matches!(self.demand, Some(Demand::Requested { .. }));
                    let unrequested_empty = original.attempted == 0 && !requested;
                    let needs_first_end = original.attempted != 0
                        && original.raw.pending_h0_records() == 0
                        && self.grant.is_none()
                        && !failed
                        && !requested
                        && original.attempted < RAW_CAPACITY
                        && !shared_full;
                    // Pre-grant extension on a linked lane: a quantum with
                    // an in-flight journaled START, or with only count-only
                    // setup calls among its H0 records, stays open for the
                    // late rows — within the capacity, table and wall-time
                    // bounds, and never past a failed collection, a
                    // request, or Q.
                    #[cfg(test)]
                    let posed_pregrant_timeout = self.pose_pregrant_close_timeout;
                    #[cfg(not(test))]
                    let posed_pregrant_timeout = false;
                    let pregrant_timed_out = || {
                        posed_pregrant_timeout
                            || original.pregrant_first_poll.is_none_or(|since| {
                                Instant::now().duration_since(since) >= PREGRANT_CLOSE_TIMEOUT
                            })
                    };
                    // Short-circuit: the expensive inputs (the
                    // open-START and count-only scans, the wall-time
                    // read) evaluate only behind the cheap gate, so
                    // unlinked, post-grant, failed and requested lanes
                    // pay nothing here. The inputs are retained for
                    // the close-reason counter below.
                    let pre_grant = self.grant.is_none();
                    let journal_linked = self.producers.journal_linked();
                    let cheap_open = pre_grant && journal_linked && !failed && !requested;
                    let pregrant_inputs = cheap_open.then(|| PregrantExtendInputs {
                        pre_grant,
                        journal_linked,
                        failed,
                        requested,
                        attempted: original.attempted,
                        pending_h0: original.raw.pending_h0_records(),
                        begin_table_full_or_refused: original.raw.begin_table_full_or_refused()
                            || shared_full,
                        hold_open: original.raw.has_open_affecting_start()
                            || original.raw.h0_records_all_count_only(lane.subset().plan()),
                        timed_out: pregrant_timed_out(),
                    });
                    let pregrant_extend = pregrant_inputs.is_some_and(should_extend);
                    if !unrequested_empty && !needs_first_end && !pregrant_extend {
                        // A requested transaction must not bind on a stale
                        // no-backlog poll: rows may have landed since idle
                        // services last pulled. The finish's first advance
                        // is requested too (it carries Q), so it takes the
                        // same one fresh pull past the begin; the flag keeps
                        // the quiet case to a single wasted pull per
                        // transaction.
                        if requested && original.attempted == 0 && !original.request_pulled {
                            original.request_pulled = true;
                        } else {
                            // F4: count the pre-grant linked close under
                            // its first failing conjunct. Behind the
                            // cheap gate the retained inputs name it;
                            // before the gate only the cheap facts can
                            // have failed.
                            if pre_grant && journal_linked {
                                let reason = match pregrant_inputs {
                                    Some(inputs) => pregrant_close_reason(inputs, q.is_some())
                                        .expect("a declined extension names its cause"),
                                    None if failed => PregrantCloseReason::Custody,
                                    None => {
                                        debug_assert!(requested, "the cheap gate names its cause");
                                        if q.is_some() {
                                            PregrantCloseReason::Q
                                        } else {
                                            PregrantCloseReason::Request
                                        }
                                    }
                                };
                                self.note_pregrant_close(reason);
                            }
                            budget.spend(1);
                            return (Phase::Binding(original), Ok(Step::Continue));
                        }
                    }
                }
                let work = budget
                    .remaining_actions
                    .min(MAX_PENDING)
                    .min(RAW_CAPACITY - original.attempted)
                    .min(MAX_PENDING - original.raw.pending_h0_records());
                if work == 0 {
                    return (Phase::Collecting(original), Ok(Step::Yield));
                }
                let continued = match q {
                    Some(q) => io.continue_raw_at_q(
                        lane,
                        &mut original.raw,
                        coordinator.joint_capture_mut().adapter_mut(),
                        q,
                        work,
                    ),
                    None => io.continue_raw(
                        lane,
                        &mut original.raw,
                        coordinator.joint_capture_mut().adapter_mut(),
                        work,
                    ),
                };
                let poll = retain_on_refusal!(Phase::Collecting(original), continued);
                original.attempted += poll.attempted;
                original.poll = poll;
                budget.spend(poll.attempted.max(1));
                let step = if poll.attempted == 0 {
                    Step::Yield
                } else {
                    Step::Continue
                };
                (Phase::Collecting(original), Ok(step))
            }
            Phase::Binding(mut original) => {
                let reserve = coordinator.registry().semantic_storage_reserver();
                let reports = match CollectedReports::new(lane, &original.raw, &reserve) {
                    Ok(reports) => reports,
                    Err(reason) => return (Phase::Binding(original), Err(reason)),
                };
                original.reports = Some(reports);
                let bound = match q {
                    Some(q) => {
                        let discovery = match io.finish_discovery_domain() {
                            Ok(domain) => domain.clone(),
                            Err(reason) => return (Phase::Binding(original), Err(reason)),
                        };
                        super::bind_collected_semantic_callers_at_q(
                            coordinator,
                            lane,
                            &mut original.raw,
                            &self.producers,
                            &discovery,
                            q,
                        )
                    }
                    None => super::bind_collected_semantic_callers(
                        coordinator,
                        lane,
                        &mut original.raw,
                        &self.producers,
                    ),
                };
                retain_on_refusal!(Phase::Binding(original), bound);
                budget.spend(1);
                (Phase::AwaitH0(original), Ok(Step::Continue))
            }
            Phase::AwaitH0(mut original) => {
                let ticked = match q {
                    Some(q) => io.tick_collected_at_q(
                        lane,
                        coordinator.semantic_bindings_mut().bindings_for_tick(),
                        &mut original.raw,
                        q,
                    ),
                    None => io.tick_collected(
                        lane,
                        coordinator.semantic_bindings_mut().bindings_for_tick(),
                        &mut original.raw,
                    ),
                };
                let batch = retain_on_refusal!(Phase::AwaitH0(original), ticked);
                // A successful at-Q tick can declare loss while still
                // permitting Finish. Keep that declaration on the lane
                // before any fallible merge; later healthy ticks and
                // retries cannot turn it into a lossless final drain.
                if q.is_some()
                    && batch.outcomes().iter().any(|outcome| {
                        matches!(outcome, TickOutcome::Invalidation(loss)
                            if matches!(loss.scope(), InvalidationScope::CoverageFailed))
                    })
                {
                    lane.finish_window_loss = true;
                }
                budget.spend(1);
                let before = original.h0_accumulated();
                let has_pending_scans = batch.has_pending_scans();
                let has_future_job = batch.awaited_jobs_pending();
                let has_hold = batch.awaited_hold_pending();
                let complete = match original
                    .reports
                    .as_mut()
                    .expect("prepaid before New")
                    .merge(batch)
                {
                    Ok(complete) => complete,
                    Err(reason) => {
                        self.note_merge_refused_births(&original);
                        return (Phase::AwaitH0(original), Err(reason));
                    }
                };
                if !complete {
                    if original.note_h0_merge(before, has_pending_scans, has_future_job, has_hold) {
                        original.h0_guard_trip = Some("h0_no_progress_no_job_no_hold_expired");
                        let expired =
                            match io.expire_collected_h0_for_guard(lane, &mut original.raw) {
                                Ok(expired) => expired,
                                Err(reason) => {
                                    return (Phase::AwaitH0(original), Err(reason));
                                }
                            };
                        let complete = match original
                            .reports
                            .as_mut()
                            .expect("prepaid before New")
                            .merge(expired)
                        {
                            Ok(complete) => complete,
                            Err(reason) => {
                                self.note_merge_refused_births(&original);
                                return (Phase::AwaitH0(original), Err(reason));
                            }
                        };
                        if !complete {
                            return (Phase::AwaitH0(original), Err(SemanticRefusal::Unavailable));
                        }
                        let batch = original
                            .reports
                            .as_mut()
                            .expect("same reports")
                            .batch
                            .take()
                            .expect("stage once");
                        coordinator.stage_semantic_batch(batch);
                        return (Phase::Preparing(original), Ok(Step::Continue));
                    }
                    return (Phase::AwaitH0(original), Ok(Step::Yield));
                }
                let batch = original
                    .reports
                    .as_mut()
                    .expect("same reports")
                    .batch
                    .take()
                    .expect("stage once");
                coordinator.stage_semantic_batch(batch);
                (Phase::Preparing(original), Ok(Step::Continue))
            }
            Phase::Preparing(mut original) => {
                let identity = original.raw.h0_identity();
                self.prepared_base = coordinator.registry().published_revision();
                let changed = match self.demand {
                    Some(Demand::Requested { engine_changed }) => {
                        // Attempt recorded before the engine/cgroup callback.
                        self.demand = Some(Demand::Bound {
                            original: identity,
                            base_revision: self.prepared_base,
                        });
                        engine_changed
                    }
                    _ => false,
                };
                budget.spend(1);
                let prepared = match q {
                    Some(q) => io.prepare_publication_at_q_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        q,
                        acquisition,
                    ),
                    None => io.prepare_publication_with_acquisition(
                        lane,
                        coordinator,
                        &mut original.raw,
                        changed,
                        acquisition,
                    ),
                };
                retain_on_refusal!(Phase::PreparationAttempted(original), prepared);
                if q.is_some() && original.attempted == 0 && coordinator.collected_stop_candidate()
                {
                    (Phase::FinishStopReady(original), Ok(Step::Yield))
                } else {
                    (Phase::PreparingAdmissions(original), Ok(Step::Continue))
                }
            }
            Phase::PreparationAttempted(original) => (
                Phase::PreparationAttempted(original),
                Err(SemanticRefusal::Unavailable),
            ),
            Phase::PreparingAdmissions(mut original) => {
                budget.spend(1);
                retain_on_refusal!(
                    Phase::PreparingAdmissions(original),
                    coordinator.prepare_staged_semantic_batch(lane, None)
                );
                // The actual prepared entry/current lease now owns the nested
                // buffers. Refund the overlapping original-report allowance.
                drop(original.reports.take());
                (
                    Phase::BindingKeys {
                        original,
                        cursor: 0,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::BindingKeys {
                mut original,
                mut cursor,
            } => {
                let Some((prepared, owner)) = coordinator.prepared_joint_parts() else {
                    return (
                        Phase::BindingKeys { original, cursor },
                        Err(SemanticRefusal::Unavailable),
                    );
                };
                if cursor == prepared.entry_count() {
                    budget.spend(1);
                    return (Phase::Ingesting(original), Ok(Step::Continue));
                }
                if let Some(input) = prepared.admission_at(cursor) {
                    if self.grant.is_none()
                        && let Some(q) = q
                    {
                        let discovery = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            io.finish_discovery_domain()
                        );
                        // A later association comes only from this machine's
                        // real prepared original, never Q's optional metadata.
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_preparation(owner.adapter(), &self.producers)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original
                                .raw
                                .validate_collected_q(&self.producers, discovery, q)
                        );
                    }
                    if owner.adapter_mut().bind_admitted_key(input).is_ok() && self.grant.is_none()
                    {
                        let grant = retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            SessionDrainGrant::observe(&self.producers, input)
                        );
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            owner.adapter_mut().bind_session_drain(&grant)
                        );
                        self.grant = Some(grant);
                    }
                    if crate::kinds::function_id(&input.s1_facts().function)
                        .and_then(crate::semantics_objects::journal::endpoint_class)
                        == Some(EndpointClass::ProvedIrrelevant)
                    {
                        retain_on_refusal!(
                            Phase::BindingKeys { original, cursor },
                            original.raw.classify_ordinary(input)
                        );
                    }
                }
                cursor += 1;
                budget.spend(1);
                (Phase::BindingKeys { original, cursor }, Ok(Step::Continue))
            }
            Phase::Ingesting(original) => {
                budget.spend(1);
                let identity = original.raw.h0_identity();
                // Retained COMPLETE/claims need actual ingestion even when
                // no new wire arrived. A canonically quiet original may use
                // the existing negative-only path and its mandatory audit.
                let empty_disposition = if self.grant.is_some() {
                    retain_on_refusal!(
                        Phase::Ingesting(original),
                        original.raw.can_dispose_empty(
                            coordinator.joint_capture().adapter(),
                            &self.producers,
                        )
                    )
                } else {
                    false
                };
                if self.grant.is_none() || empty_disposition {
                    let cause = if self.grant.is_none() {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedNoGrant
                    } else {
                        crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause::SkippedEmpty
                    };
                    coordinator.dispose_prepared_claims_s1_for_cause(cause);
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                let result = original.raw.ingest(
                    coordinator.joint_capture_mut().adapter_mut(),
                    &self.producers,
                    self.grant.as_ref().expect("real retained admission grant"),
                );
                match result {
                    Ok(ingested) => (
                        Phase::Claiming {
                            original: ingested,
                            identity,
                            base: self.prepared_base,
                        },
                        Ok(Step::Continue),
                    ),
                    Err((raw, _)) => (
                        Phase::Ingesting(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::StagingNegative(original) => {
                budget.spend(1);
                if coordinator.stage_next_prepared_admission(
                    self.grant.is_none(),
                    self.producers.journal_linked(),
                ) {
                    return (Phase::StagingNegative(original), Ok(Step::Continue));
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    return (
                        Phase::StagingNegative(original),
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                let identity = original.raw.h0_identity();
                let reason = if self.finish_original == Some(identity) {
                    RawDisposeReason::TerminalLoss
                } else if original.attempted == 0 {
                    RawDisposeReason::Empty
                } else if original.attempted == RAW_CAPACITY {
                    RawDisposeReason::Capacity
                } else {
                    RawDisposeReason::NoAdmission
                };
                match original.raw.dispose_without_ingest(
                    coordinator.joint_capture_mut(),
                    &self.producers,
                    reason,
                ) {
                    Ok(disposed) => {
                        // Ruling O6-2b: a pre-key disposal's open calls
                        // are counted, named loss: one typed gap row per
                        // image with its exact call count. The images
                        // re-enter Joint at the next admission that
                        // binds above the disposal's fence.
                        if let Some(gap) = disposed.failure().map(|failure| failure.gap)
                            && crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, 0)
                                .is_some()
                        {
                            for &calls in disposed.pregrant_losses() {
                                if let Some(reason) = crate::semantics_objects::journal::joint_driver::pregrant_loss_gap_reason(gap, calls) {
                                    coordinator.note_scope_gap(
                                        crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                                        reason,
                                    );
                                }
                            }
                            // F4: the close-reason counts for the R2 decision,
                            // only when the disposal released open calls.
                            #[cfg(debug_assertions)]
                            if !disposed.pregrant_losses().is_empty() {
                                eprintln!(
                                "p11scope: pre-grant disposal released open calls as loss: \
                                 reason={reason:?} closes={:?} images={}",
                                self.pregrant_close_counts,
                                disposed.pregrant_losses().len(),
                            );
                            }
                        }
                        (
                            Phase::Negative {
                                original: disposed,
                                identity,
                                base: self.prepared_base,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Err((raw, _)) => (
                        Phase::StagingNegative(Collected { raw, ..original }),
                        Err(SemanticRefusal::Unavailable),
                    ),
                }
            }
            Phase::Claiming {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let next = retain_on_refusal!(
                    Phase::Claiming {
                        original,
                        identity,
                        base
                    },
                    coordinator.claim_next_prepared_admission(&self.producers, &original)
                );
                let phase = if next.is_some() {
                    Phase::Claiming {
                        original,
                        identity,
                        base,
                    }
                } else {
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base,
                    }
                };
                (phase, Ok(Step::Continue))
            }
            Phase::InstallingClosure {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let installed = retain_on_refusal!(
                    Phase::InstallingClosure {
                        original,
                        identity,
                        base
                    },
                    native_for_phase(io, lane, &self.births, q, |io| coordinator
                        .joint_capture_mut()
                        .adapter_mut()
                        .install_closure_grant(&SessionClosureGrant::observe(io.attachment())))
                );
                if !installed {
                    return (
                        Phase::InstallingClosure {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                // End the immutable Capture/native view before the actual
                // candidate consumer mutably validates that same Capture.
                (
                    Phase::Births {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Births {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                // D2 structural exit: every pass accounts at the
                // wrapper's single point. Only a batch that is not
                // this lane's escapes as Err (owner refusals) and
                // retains Births untouched, exactly as before; all
                // other refusals terminate inside the wrapper as
                // counted loss rows, and the machine advances.
                let disposition = retain_on_refusal!(
                    Phase::Births {
                        original,
                        identity,
                        base
                    },
                    coordinator.decide_joint_births(
                        &original,
                        &self.producers,
                        &mut self.births,
                        |candidate, absence, input, binding, proof, adapter| match q {
                            Some(q) => io.consume_birth_at_q(
                                lane, candidate, absence, input, binding, proof, adapter, q
                            ),
                            None => io.consume_birth(
                                lane, candidate, absence, input, binding, proof, adapter
                            ),
                        },
                    )
                );
                // The Births tail, bounded per step: re-offer
                // transiently refused births (evict each named key's
                // router observation so a fresh instance can carry a
                // new birth; a key the lane cannot re-offer lands its
                // original refusal as final, exactly once), tick the
                // reseed cooldowns and fallback backoffs, re-queue
                // images whose feeds still wait on a rebirth, then
                // process reseed work items: clear each image's
                // pinned bootstrap cuts (stale below-cut evidence
                // would mismatch its fresh birth), then re-arm its
                // router retries so its next continued observation
                // offers one more birth at/above the fence. At most
                // one stride of leaf units per step; the rest resumes
                // next step from its cursor. Images the lane cannot
                // re-arm (unknown, retired, or a shell lane with no
                // capture) stay S1Only with their deferred gap
                // already disclosed. Every refusal the tail meets
                // (an oversized or capped re-offer, a retry left
                // unarmed at the router's cap) is counted and named
                // inside it; the typed record is test accounting.
                let tail =
                    coordinator.run_births_tail(disposition.reoffers, lane.live_capture_mut());
                #[cfg(test)]
                lane.note_reseed_rearms_for_test(&tail.rearm_started);
                #[cfg(not(test))]
                let _ = tail;
                (
                    Phase::Staging {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Staging {
                mut original,
                identity,
                base,
            } => {
                budget.spend(1);
                let staged = coordinator
                    .stage_next_prepared_admission_with_disposition(&self.producers, &mut original);
                let more = match staged {
                    Ok(more) => more,
                    Err(reason) => {
                        let stage = coordinator
                            .prepared_staging_progress(lane)
                            .map_or(0, |(_, stage, _, _)| stage);
                        self.staging_detail = Some(StagingDetail::StageNext { reason, stage });
                        return (
                            Phase::Staging {
                                original,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        );
                    }
                };
                if more {
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    );
                }
                if !coordinator.finish_prepared_semantic_batch(lane) {
                    let (claim, stage, len, domain) = coordinator
                        .prepared_staging_progress(lane)
                        .unwrap_or((0, 0, 0, false));
                    self.staging_detail = Some(StagingDetail::Finish {
                        claim,
                        stage,
                        len,
                        domain,
                    });
                    return (
                        Phase::Staging {
                            original,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                (
                    Phase::Auditing {
                        original,
                        identity,
                        base,
                    },
                    Ok(Step::Continue),
                )
            }
            Phase::Auditing {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_ingested_quantum(
                        original.take().expect("one actual ingestion"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => {
                        self.audit_refusal = None;
                        self.audit_refusal_detail = None;
                        (
                            Phase::Audited {
                                frame: Some(frame),
                                identity,
                                base,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Ok(Err((ingested, reason))) => {
                        self.audit_refusal = Some(reason.code());
                        // Name which subject check disagreed with the
                        // mark, re-read at the refused quantum's
                        // frontier; other codes carry no subject.
                        self.audit_refusal_detail =
                            if reason == RawQuantumRefusal::DispositionMismatch {
                                coordinator.joint_s1only_mismatch_detail(ingested.frontier())
                            } else {
                                None
                            };
                        (
                            Phase::Auditing {
                                original: ingested,
                                identity,
                                base,
                            },
                            Err(SemanticRefusal::Unavailable),
                        )
                    }
                    Err(reason) => (
                        Phase::Auditing {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Negative {
                original,
                identity,
                base,
            } => {
                budget.spend(1);
                let mut original = Some(original);
                let result = native_for_phase(io, lane, &self.births, q, |io| {
                    let attachment = io.attachment();
                    let (_, _, fault) = io.into_parts();
                    coordinator.audit_disposed_quantum(
                        original.take().expect("one original negative"),
                        &self.producers,
                        attachment,
                        &ActualFault(fault),
                    )
                });
                match result {
                    Ok(Ok(frame)) => (
                        Phase::Audited {
                            frame: Some(frame),
                            identity,
                            base,
                        },
                        Ok(Step::Continue),
                    ),
                    Ok(Err((disposed, _))) => (
                        Phase::Negative {
                            original: disposed,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    ),
                    Err(reason) => (
                        Phase::Negative {
                            original: original
                                .expect("native construction refused before acquisition"),
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::Audited {
                mut frame,
                identity,
                base,
            } => {
                let before = budget.remaining_actions;
                let final_original = self.finish_original == Some(identity);
                #[cfg(test)]
                let wedged = self.pose_no_progress_poll;
                #[cfg(not(test))]
                let wedged = false;
                let result = if wedged {
                    Ok(Ok(JointCommitProgress::Pending))
                } else {
                    native_for_phase(io, lane, &self.births, q, |io| {
                        if final_original {
                            coordinator.commit_joint_finish_batch_with_io(
                                io,
                                &self.producers,
                                &mut frame,
                                &mut self.finish_disposed,
                                &mut self.finish_completed,
                                &mut budget.remaining_actions,
                            )
                        } else {
                            coordinator.commit_joint_batch_with_io(
                                io,
                                &self.producers,
                                &mut frame,
                                &mut budget.remaining_actions,
                            )
                        }
                    })
                };
                // No-progress signal for the finish bound, measured before
                // the yield below forces its own action spend.
                let progressed = budget.remaining_actions != before;
                if !progressed {
                    budget.spend(1);
                }
                match result {
                    Ok(Ok(JointCommitProgress::Published(receipt))) => {
                        self.finish_no_progress_polls = 0;
                        self.audit_no_progress_polls = 0;
                        self.finish_no_progress_since = None;
                        // The EVENTS ring-loss and length-stash polls
                        // move to the post-publish phase: they are
                        // native counter reads, so each runs only
                        // against its own budgeted action instead of
                        // past an exhausted slice. The counters are
                        // cumulative, so a deferred rise discloses on
                        // the next budgeted pass, never silently.
                        (
                            Phase::PublishedLossPoll {
                                receipt,
                                identity,
                                base,
                                final_original,
                                ring_polled: false,
                                stash_insert_polled: false,
                                stash_mismatch_polled: false,
                            },
                            Ok(Step::Continue),
                        )
                    }
                    Ok(Ok(JointCommitProgress::Pending)) => {
                        // Wall-time no-progress bound, finish and
                        // running alike: a wedged audit spends nothing
                        // and publishes nothing, forever. Spending and
                        // publication reset the stall clock; the bound
                        // records a named gap, latches the trip cause
                        // for the re-arm's counted gaps (or the exit
                        // hold's stderr disclosure when the re-arm is
                        // refused), and refuses, keeping the retained
                        // frame and its audit tags for the abandon and
                        // diagnosis. The two modes share the clock but
                        // count separately; a mode flip restarts it, so
                        // a running stall and a finish stall never fuse
                        // into one trip.
                        if !progressed {
                            if q.is_some() {
                                if self.audit_no_progress_polls > 0 {
                                    self.finish_no_progress_since = None;
                                }
                                self.audit_no_progress_polls = 0;
                                self.finish_no_progress_polls =
                                    self.finish_no_progress_polls.saturating_add(1);
                                let now = Instant::now();
                                let since = *self.finish_no_progress_since.get_or_insert(now);
                                let stalled = now.duration_since(since);
                                if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                                    let polls = self.finish_no_progress_polls;
                                    let watermarks = frame
                                        .as_ref()
                                        .map(IngestedJointQuantum::no_progress_watermarks);
                                    self.finish_no_progress_trip =
                                        Some(FinishNoProgressTrip { polls, stalled });
                                    coordinator.note_scope_gap(
                                        "joint finish made no progress".to_string(),
                                        format!(
                                            "{}s without progress across {} consecutive finish polls in \
                                             Audited; abandoning the finish for exit; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                            stalled.as_secs(),
                                            polls,
                                            watermarks.map(|bounds| bounds.0),
                                            watermarks.and_then(|bounds| bounds.1),
                                            watermarks.and_then(|bounds| bounds.2),
                                        ),
                                    );
                                    return (
                                        Phase::Audited {
                                            frame,
                                            identity,
                                            base,
                                        },
                                        Err(SemanticRefusal::Unavailable),
                                    );
                                }
                            } else {
                                if self.finish_no_progress_polls > 0 {
                                    self.finish_no_progress_since = None;
                                }
                                self.finish_no_progress_polls = 0;
                                self.audit_no_progress_polls =
                                    self.audit_no_progress_polls.saturating_add(1);
                                let now = Instant::now();
                                let since = *self.finish_no_progress_since.get_or_insert(now);
                                let stalled = now.duration_since(since);
                                if stalled >= JOINT_FINISH_NO_PROGRESS_TIMEOUT {
                                    // Watchdog park (partial, never stop):
                                    // delivery-stuck consumers degrade
                                    // with counted loss and the frame
                                    // continues past them; only a frame
                                    // no park can unblock trips into
                                    // abandon and re-arm. A seal
                                    // barrier skips the park: its
                                    // stuck consumers trip into re-arm
                                    // and scoped void (which sheds the
                                    // barrier) instead of degrading
                                    // every frame behind it. A fresh
                                    // stall clock covers the resumed
                                    // frame (forced-fallback deliveries
                                    // take budgeted polls). The barrier
                                    // scan and the park run bounded
                                    // (one stride per tick) on a small
                                    // watchdog reserve, not the tick's
                                    // remaining budget, so a tight tick
                                    // never starves the trip decision;
                                    // either may still yield and resume
                                    // next tick on huge tables (the
                                    // stall clock keeps running, so a
                                    // genuinely wedged frame still
                                    // trips). A completed barrier
                                    // decision is retained while the
                                    // same frame and frontier stand,
                                    // so a scan that consumed its
                                    // whole reserve still leaves the
                                    // next tick's reserve to the park.
                                    let mut watchdog_budget =
                                        crate::semantics_objects::journal::SCOPED_RECOVERY_SLICE;
                                    // Reuse the retained barrier decision
                                    // while the same frame and frontier
                                    // stand: a clear scan that consumed
                                    // its whole reserve hands this
                                    // tick's reserve to the park
                                    // instead of rescanning. A changed
                                    // frame or frontier rescans.
                                    let frontier =
                                        coordinator.joint_capture().adapter().consumed_frontier();
                                    let barrier = match self
                                        .watchdog_barrier_decision
                                        .as_ref()
                                        .and_then(|decision| decision.matches(identity, frontier))
                                    {
                                        Some(barrier) => barrier,
                                        None => {
                                            let mut scan_budget = watchdog_budget;
                                            let barrier = match coordinator
                                                .joint_capture_mut()
                                                .adapter_mut()
                                                .has_seal_barrier_bounded(&mut scan_budget)
                                            {
                                                crate::semantics_objects::journal::BarrierCheck::Barrier => {
                                                    true
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Clear => {
                                                    false
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::BirthMismatch => {
                                                    // The watchdog park check scans barrier
                                                    // only, never birth coverage.
                                                    unreachable!(
                                                        "watchdog barrier scan never reports birth mismatch"
                                                    )
                                                }
                                                crate::semantics_objects::journal::BarrierCheck::Yielded => {
                                                    return (
                                                        Phase::Audited {
                                                            frame,
                                                            identity,
                                                            base,
                                                        },
                                                        Ok(Step::Yield),
                                                    );
                                                }
                                            };
                                            watchdog_budget = scan_budget;
                                            self.watchdog_barrier_decision =
                                                Some(WatchdogBarrierDecision {
                                                    identity,
                                                    frontier,
                                                    barrier,
                                                });
                                            barrier
                                        }
                                    };
                                    let parked = if barrier {
                                        0
                                    } else {
                                        match frame.as_mut().map(|frame| {
                                            frame.park_stuck_consumers_bounded(&mut watchdog_budget)
                                        }) {
                                            None | Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    0,
                                                ),
                                            ) => 0,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Done(
                                                    parked,
                                                ),
                                            ) => parked,
                                            Some(
                                                crate::semantics_objects::journal::joint_audit::ParkProgress::Yielded,
                                            ) => {
                                                return (
                                                    Phase::Audited {
                                                        frame,
                                                        identity,
                                                        base,
                                                    },
                                                    Ok(Step::Yield),
                                                );
                                            }
                                        }
                                    };
                                    if parked > 0 {
                                        self.audit_no_progress_polls = 0;
                                        self.finish_no_progress_polls = 0;
                                        self.finish_no_progress_since = None;
                                        return (
                                            Phase::Audited {
                                                frame,
                                                identity,
                                                base,
                                            },
                                            Ok(Step::Yield),
                                        );
                                    }
                                    let polls = self.audit_no_progress_polls;
                                    let watermarks = frame
                                        .as_ref()
                                        .map(IngestedJointQuantum::no_progress_watermarks);
                                    self.audit_no_progress_trip =
                                        Some(FinishNoProgressTrip { polls, stalled });
                                    coordinator.note_scope_gap(
                                        "joint audit made no progress".to_string(),
                                        format!(
                                            "{}s without progress across {} consecutive commit polls in \
                                             Audited; abandoning the stuck frame; \
                                             h0_below={:?}, staged_max={:?}, floor={:?}",
                                            stalled.as_secs(),
                                            polls,
                                            watermarks.map(|bounds| bounds.0),
                                            watermarks.and_then(|bounds| bounds.1),
                                            watermarks.and_then(|bounds| bounds.2),
                                        ),
                                    );
                                    return (
                                        Phase::Audited {
                                            frame,
                                            identity,
                                            base,
                                        },
                                        Err(SemanticRefusal::Unavailable),
                                    );
                                }
                            }
                        } else {
                            self.finish_no_progress_polls = 0;
                            self.audit_no_progress_polls = 0;
                            self.finish_no_progress_since = None;
                        }
                        // Cadence: a seal retry stall re-observes
                        // one take-raced key before the next attempt,
                        // so one refresh scan lands per stall instead
                        // of starving behind the burst. Debit before
                        // work: an exhausted credit or a past service
                        // deadline preserves every interest with zero
                        // new I/O for the next eligible step. No
                        // queued interests means no raced take, and
                        // the service stays a pure yield.
                        if budget.available() {
                            lane.service_take_refresh_sweep(
                                &mut budget.remaining_actions,
                                budget.deadline,
                            );
                        }
                        (
                            Phase::Audited {
                                frame,
                                identity,
                                base,
                            },
                            Ok(Step::Yield),
                        )
                    }
                    Ok(Err(_)) => (
                        Phase::Audited {
                            frame,
                            identity,
                            base,
                        },
                        Err(SemanticRefusal::Unavailable),
                    ),
                    Err(reason) => (
                        Phase::Audited {
                            frame,
                            identity,
                            base,
                        },
                        Err(reason),
                    ),
                }
            }
            Phase::PublishedLossPoll {
                receipt,
                identity,
                base,
                final_original,
                ring_polled,
                stash_insert_polled,
                stash_mismatch_polled,
            } => {
                let mut ring_polled = ring_polled;
                let mut stash_insert_polled = stash_insert_polled;
                let mut stash_mismatch_polled = stash_mismatch_polled;
                let mut stash_mismatch_delta = None;
                // Each native loss lookup is budgeted before it
                // runs: an exhausted slice defers the remaining
                // polls to the next pass instead of reading past
                // the budget or deadline. The two stash lookups run
                // separately, in the plain commit path's order; the
                // insert delta waits in the lane for its mismatch
                // half, and both disclose together once the mismatch
                // lookup lands. The lane-held wait is shared with the
                // terminal hold, so an interrupted slice never strands
                // it in this dropped phase.
                if !ring_polled && budget.available() {
                    budget.spend(1);
                    coordinator.poll_and_disclose_events_ring_loss(lane);
                    ring_polled = true;
                }
                if !stash_insert_polled && budget.available() {
                    budget.spend(1);
                    let _ = lane.poll_length_stash_insert_loss();
                    stash_insert_polled = true;
                }
                if !stash_mismatch_polled && budget.available() {
                    budget.spend(1);
                    stash_mismatch_delta = lane.poll_length_stash_mismatch_loss();
                    stash_mismatch_polled = true;
                }
                if !ring_polled || !stash_insert_polled || !stash_mismatch_polled {
                    return (
                        Phase::PublishedLossPoll {
                            receipt,
                            identity,
                            base,
                            final_original,
                            ring_polled,
                            stash_insert_polled,
                            stash_mismatch_polled,
                        },
                        Ok(Step::Yield),
                    );
                }
                let stash_insert_delta = lane.take_pending_stash_insert_delta();
                coordinator.disclose_retained_length_stash_loss(
                    lane,
                    stash_insert_delta,
                    stash_mismatch_delta,
                );
                if final_original {
                    self.finish_receipt = Some(receipt);
                }
                // The polls ran before the demand check below can
                // return early, so a publish that outruns its
                // demand still discloses.
                if let Some(Demand::Bound {
                    original,
                    base_revision,
                }) = self.demand
                {
                    if original != identity || base_revision != base {
                        return (Phase::Idle, Err(SemanticRefusal::Unavailable));
                    }
                    self.demand = Some(Demand::Published(receipt));
                }
                // A published quantum is sealed history, never
                // abandoned: its feeds leave the stuck-session
                // candidate set for the next quantum.
                coordinator.reset_quantum_touched_feeds();
                (Phase::Idle, Ok(Step::Published))
            }
        }
    }
}

/// No Session borrow survives a leaf call. The retained producer allocation
/// is captured once; every operation checks it against the same live owner.
#[allow(dead_code)] // The actual Session bridge is staged until ordinary driver selection.
pub(super) struct SessionMachineIo {
    pub(super) producers: SessionDrainProducers,
    discovery: Option<DiscoveryDomain>,
}

#[allow(dead_code)] // Paired with the inactive actual Session entrypoints below.
impl SessionMachineIo {
    fn live_owner<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        if lane.domain() != self.producers.native_domain() {
            return Err(SemanticRefusal::Unavailable);
        }
        let live = lane
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished
            || !live
                .session
                .drain_producers()
                .as_ref()
                .is_some_and(|own| own.same_producers(&self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }

    fn live<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        if live.gated {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }

    fn live_at_q<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
        q: &CollectedFinishQ,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if !q.matches_owner(&self.producers, discovery)
            || self
                .discovery
                .as_ref()
                .is_some_and(|own| !own.same_allocation(discovery))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }
}

impl JointMachineIo for SessionMachineIo {
    fn producers(&self) -> &SessionDrainProducers {
        &self.producers
    }

    fn stage_events(
        &mut self,
        lane: &mut AttestedSemanticLane,
        quantum: usize,
        stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        // Gated, finished or foreign lanes keep today's direct reads:
        // the queue only ever moves bytes the collector would read.
        let live = match self.live(lane) {
            Ok(live) => live,
            Err(_) => return crate::events::EventsStageOutcome::default(),
        };
        let drain = match live.session.event_drain() {
            Ok(drain) => drain,
            Err(_) => return crate::events::EventsStageOutcome::default(),
        };
        drain.stage_events(quantum, stop)
    }

    fn service_unlinked_discovery(
        &mut self,
        lane: &mut AttestedSemanticLane,
        work: usize,
        deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        let live = self.live(lane)?;
        live.capture
            .service_live_discovery_until(&mut live.session, work, deadline)
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn request_finish_stop(
        &mut self,
        lane: &mut AttestedSemanticLane,
    ) -> Result<(), SemanticRefusal> {
        self.live_owner(lane)?;
        lane.request_semantic_stop();
        Ok(())
    }

    fn observe_finish_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        grant: Option<&SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        let observed = live
            .session
            .observe_collected_finish_q(&self.producers, grant)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if let Some(q) = observed.as_ref() {
            self.discovery = Some(
                live.session
                    .collected_finish_discovery_domain(q)
                    .map_err(|_| SemanticRefusal::Unavailable)?
                    .clone(),
            );
        }
        Ok(observed)
    }

    fn finish_discovery_domain(&self) -> Result<&DiscoveryDomain, SemanticRefusal> {
        self.discovery.as_ref().ok_or(SemanticRefusal::Unavailable)
    }

    fn collect_raw_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        q: &CollectedFinishQ,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        let (drain, rows, fault) = live
            .session
            .joint_collection_io_at_q(q)
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        RawJointQuantum::begin_bounded_with_adapter(
            drain,
            rows,
            capacity,
            work,
            Some(q.events_stop()),
            &fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        q: &CollectedFinishQ,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        let (drain, rows, fault) = live
            .session
            .joint_collection_io_at_q(q)
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        raw.continue_bounded_with_adapter(
            drain,
            rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?,
            work,
            Some(q.events_stop()),
            &fault,
            &self.producers,
            adapter,
        )
    }

    fn service_finish_discovery(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        q: &CollectedFinishQ,
        work: usize,
    ) -> Result<LaneDrainOutcome, SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        coordinator.service_collected_finish_session(&mut live.session, q, work)
    }

    fn finish_h0_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
    ) -> Result<usize, SemanticRefusal> {
        let live = lane.live.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if live.finished || !q.matches_owner(&self.producers, discovery) {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .collected_stop_at_q_storage_bytes(raw, adapter, &self.producers, discovery, q)
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn finish_h0_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        q: &CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?
            .clone();
        let positions = live
            .session
            .discovery_positions()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if positions.consumer != q.discovery_stop()
            || coordinator.collected_finish_discovery_pending(live.session.staged_discovery_len())
        {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .stop_collected_at_q(
                raw,
                coordinator.joint_capture().adapter(),
                &self.producers,
                &discovery,
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn collect_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        let live = self.live(lane).map_err(|_| RawQuantumRefusal::Stopped)?;
        let (drain, rows, fault) = live
            .session
            .joint_collection_io()
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        RawJointQuantum::begin_bounded_with_adapter(
            drain,
            rows,
            capacity,
            work,
            None,
            &fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        let live = self.live(lane).map_err(|_| RawQuantumRefusal::Stopped)?;
        let (drain, rows, fault) = live
            .session
            .joint_collection_io()
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        raw.continue_bounded_with_adapter(drain, rows, work, None, &fault, &self.producers, adapter)
    }

    fn tick_collected(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.live(lane)?;
        lane.tick_collected(bindings, raw)
    }

    fn pending_h0_at_q_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
    ) -> Result<Option<usize>, SemanticRefusal> {
        let live = lane.live.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        if live.finished
            || !live
                .session
                .collected_finish_discovery_domain(q)
                .is_ok_and(|actual| actual.same_allocation(discovery))
            || !live
                .session
                .drain_producers()
                .as_ref()
                .is_some_and(|own| own.same_producers(&self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .pending_h0_at_q_storage_bytes(raw, adapter, &self.producers, discovery, q)
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn resolve_pending_h0_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        live.capture
            .resolve_collected_pending_at_q(
                &mut live.session,
                raw,
                adapter,
                &self.producers,
                discovery,
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn expire_collected_h0_for_guard(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        // Guard expiry is terminal disposal, not service: it runs on a
        // gated lane (a Finish gates, then its stall guard must still
        // expire waiters and publish), failing closed only on owner,
        // finished or producer mismatch like the at-Q paths.
        self.live_owner(lane)?;
        lane.expire_joint_h0_stall_for_guard(raw)
    }

    fn prepare_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
    ) -> anyhow::Result<()> {
        self.live(lane).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication(engine_changed, lane, raw, &self.producers)
    }

    fn prepare_publication_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.live(lane).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication_with_acquisition(
            engine_changed,
            lane,
            raw,
            &self.producers,
            acquisition,
        )
    }

    fn tick_collected_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: &CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.live_at_q(lane, q)?;
        lane.tick_collected_at_q(bindings, raw, q)
    }

    fn prepare_publication_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
    ) -> anyhow::Result<()> {
        self.live_at_q(lane, q).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication(changed, lane, raw, &self.producers)
    }

    fn prepare_publication_at_q_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.live_at_q(lane, q).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication_with_acquisition(
            changed,
            lane,
            raw,
            &self.producers,
            acquisition,
        )
    }

    #[allow(clippy::too_many_arguments)] // Delegate the same original candidate/negative/native subject to Capture.
    fn consume_birth(
        &mut self,
        lane: &mut AttestedSemanticLane,
        candidate: H0BirthCandidate,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        let live = self
            .live(lane)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.consume_birth(
            &mut live.session,
            candidate,
            absence,
            input,
            binding,
            &live.attached,
            proof,
            adapter,
        )
    }

    #[allow(clippy::too_many_arguments)] // The same original candidate is checked against its Q-bound owner.
    fn consume_birth_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        candidate: H0BirthCandidate,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.consume_birth(
            &mut live.session,
            candidate,
            absence,
            input,
            binding,
            &live.attached,
            proof,
            adapter,
        )
    }

    fn acquire_absence(
        &mut self,
        lane: &mut AttestedSemanticLane,
        binding: &SemanticCallerBinding,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, BirthObservationRefusal> {
        let live = self
            .live(lane)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.acquire_absence_birth(
            &mut live.session,
            binding,
            &live.attached,
            slot,
            adapter,
        )
    }

    fn absence_query_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        object: PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        let live = lane.live.as_deref()?;
        if live.gated
            || live.finished
            || !self
                .producers
                .same_producers(&live.session.drain_producers()?)
        {
            return None;
        }
        live.session
            .absence_query_storage_bytes(object, target_copy)
    }

    fn with_native<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.live(lane)?;
        lane.with_joint_commit_io_for_births(witnesses, inspect)
    }

    fn with_native_at_q<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        q: &CollectedFinishQ,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.live_at_q(lane, q)?;
        lane.with_joint_commit_io_for_births(witnesses, inspect)
    }
}

#[cfg(test)]
thread_local! {
    /// Posed no-progress trip for the exit-hold twin: substituted lanes
    /// carry no live machine to trip, so the twin stages the trip here
    /// (like the lane's `scripted_*` seams stage machine behavior) and
    /// the accessor returns it. Cleared by the twin when done.
    static POSED_NO_PROGRESS_TRIP: std::cell::Cell<Option<FinishNoProgressTrip>> =
        const { std::cell::Cell::new(None) };
    /// Posed running-commit no-progress trip for the exit-hold twin: a
    /// separate override from the finish trip above, so posing one never
    /// names the other. Cleared by the twin when done.
    static POSED_AUDIT_NO_PROGRESS_TRIP: std::cell::Cell<Option<FinishNoProgressTrip>> =
        const { std::cell::Cell::new(None) };
    /// Posed disposition reason for the exit-hold twin: substituted
    /// lanes carry no live machine to latch, so the twin stages the
    /// latched refusal here (like the lane's `scripted_*` seams stage
    /// machine behavior) and the accessor returns it. Cleared by the
    /// twin when done.
    static POSED_DISPOSITION_REASON: std::cell::Cell<Option<SemanticRefusal>> =
        const { std::cell::Cell::new(None) };
}

impl AttestedSemanticLane {
    /// Bind the initial machine to the actual Session and canonical pool,
    /// before the first publication request. This performs no EVENTS/H0 work.
    pub(crate) fn initialize_joint(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        {
            self.joint_init_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self.scripted_joint_init {
            if scripted.is_ok() {
                // A scripted success marks the lane Joint: substituted
                // lanes carry no live machine to install.
                self.test_joint_machine = true;
            }
            return scripted;
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.gated || live.finished {
            return Err(SemanticRefusal::Unavailable);
        }
        if live.joint_machine.is_none() {
            if live.ticks != 0 || !live.stashed_refresh.is_empty() {
                return Err(SemanticRefusal::Unavailable);
            }
            let producers = live
                .session
                .drain_producers()
                .ok_or(SemanticRefusal::Unavailable)?;
            live.joint_machine = Some(LiveJointMachine::new(
                &producers,
                &coordinator.registry().semantic_storage_reserver(),
            )?);
            coordinator.note_journal_linked(producers.journal_linked());
            if !producers.journal_linked() {
                coordinator.disclose_joint_journal_unavailable_once();
            }
        }
        Ok(())
    }

    /// Inactive entrypoint: callers have not yet selected this machine in the
    /// ordinary driver. The temporary move splits scheduling state only; the
    /// canonical Capture/model/ledger and native Session stay in place.
    fn with_machine<R>(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        service: impl FnOnce(
            &mut LiveJointMachine,
            &mut Self,
            &mut InventoryCoordinator<OsProcessSource>,
            &mut SessionMachineIo,
        ) -> Result<R, SemanticRefusal>,
    ) -> Result<R, SemanticRefusal> {
        self.with_machine_owner(coordinator, false, service)
    }

    fn with_machine_owner<R>(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        terminal: bool,
        service: impl FnOnce(
            &mut LiveJointMachine,
            &mut Self,
            &mut InventoryCoordinator<OsProcessSource>,
            &mut SessionMachineIo,
        ) -> Result<R, SemanticRefusal>,
    ) -> Result<R, SemanticRefusal> {
        #[cfg(test)]
        if self.inject_pre_machine {
            return Err(SemanticRefusal::Unavailable);
        }
        if self.live.as_deref().is_some_and(|live| !live.gated) {
            self.initialize_joint(coordinator)?;
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished || (live.gated && !terminal) {
            return Err(SemanticRefusal::Unavailable);
        }
        let producers = live
            .session
            .drain_producers()
            .ok_or(SemanticRefusal::Unavailable)?;
        let discovery = live
            .joint_machine
            .as_ref()
            .and_then(|machine| machine.finish.as_ref())
            .and_then(|finish| finish.q.as_deref())
            .map(|q| live.session.collected_finish_discovery_domain(q).cloned())
            .transpose()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let mut machine = live
            .joint_machine
            .take()
            .ok_or(SemanticRefusal::Unavailable)?;
        let mut io = SessionMachineIo {
            producers,
            discovery,
        };
        let result = service(&mut machine, self, coordinator, &mut io);
        self.live
            .as_deref_mut()
            .expect("service cannot extract its native owner")
            .joint_machine = Some(machine);
        result
    }

    /// Whether this lane's Finish latched a disposition refusal, on the
    /// lane flag or in the machine.
    pub(crate) fn joint_finish_disposition_required(&self) -> bool {
        self.joint_finish_failure.is_some()
            || self.live.as_deref().is_some_and(|live| {
                live.joint_machine
                    .as_ref()
                    .is_some_and(|machine| machine.finish_disposition_required())
            })
    }

    /// The machine's latched disposition refusal, if it latched one.
    /// Reads only the machine latch (the commit-path trigger), never
    /// the lane's Finish flag, so a Finish refusal cannot misname a
    /// commit hold. In tests, a posed reason wins (substituted lanes
    /// carry no live machine).
    pub(crate) fn joint_disposition_reason(&self) -> Option<SemanticRefusal> {
        #[cfg(test)]
        if let Some(posed) = POSED_DISPOSITION_REASON.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.disposition_reason())
        })
    }

    /// Pose (or clear) the disposition reason the accessor returns, so
    /// the exit-hold twin can stage a latched lane without a live
    /// machine. Associated rather than a method: substituted lanes
    /// carry no live machine, so there is no lane state to hang it
    /// on. The twin clears it when done (thread-local).
    #[cfg(test)]
    pub(crate) fn pose_joint_disposition_reason_for_test(reason: Option<SemanticRefusal>) {
        POSED_DISPOSITION_REASON.with(|posed| {
            posed.set(reason);
        });
    }

    /// The recorded Audited no-progress trip, if the wall-time bound
    /// fired on this lane's machine. The exit hold names it on stderr:
    /// the wedged publication stands in front of the commit, so the
    /// staged gap cannot commit while the wedge stands. In tests, a
    /// posed trip wins (substituted lanes carry no live machine).
    pub(crate) fn joint_finish_no_progress_trip(&self) -> Option<FinishNoProgressTrip> {
        #[cfg(test)]
        if let Some(posed) = POSED_NO_PROGRESS_TRIP.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.finish_no_progress_trip)
        })
    }

    /// Pose (or clear) the no-progress trip the accessor returns, so
    /// the exit-hold twin can stage a tripped lane without a live
    /// machine. Associated rather than a method: substituted lanes
    /// carry no live machine, so there is no lane state to hang it
    /// on. Takes raw parts because the trip type stays inside the
    /// joint module. The twin clears it when done (thread-local).
    #[cfg(test)]
    pub(crate) fn pose_no_progress_trip_for_test(trip: Option<(u32, Duration)>) {
        POSED_NO_PROGRESS_TRIP.with(|posed| {
            posed.set(trip.map(|(polls, stalled)| FinishNoProgressTrip { polls, stalled }));
        });
    }

    /// The recorded running-commit Audited no-progress trip, if the
    /// wall-time bound fired on this lane's machine. The exit hold
    /// names it on stderr beside the finish wedge: the wedged live
    /// publication stands in front of the commit, so the staged gap
    /// cannot commit while the wedge stands. In tests, a posed trip
    /// wins (substituted lanes carry no live machine).
    pub(crate) fn joint_audit_no_progress_trip(&self) -> Option<FinishNoProgressTrip> {
        #[cfg(test)]
        if let Some(posed) = POSED_AUDIT_NO_PROGRESS_TRIP.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.audit_no_progress_trip)
        })
    }

    /// Pose (or clear) the running-commit no-progress trip the audit
    /// accessor returns. Separate from the finish pose above: the two
    /// trips name independently. The twin clears it when done.
    #[cfg(test)]
    pub(crate) fn pose_audit_no_progress_trip_for_test(trip: Option<(u32, Duration)>) {
        POSED_AUDIT_NO_PROGRESS_TRIP.with(|posed| {
            posed.set(trip.map(|(polls, stalled)| FinishNoProgressTrip { polls, stalled }));
        });
    }

    /// The typed overload cause of this lane's terminal Joint latch, if
    /// the latch is overload-shaped ([`JointOverloadCause`]). The exit
    /// hold reads this before anything consumes the lane; the terminal
    /// fold degrades an `Unavailable` finish with observed S1 data
    /// exactly when a cause stands. In tests, posed no-progress trips on
    /// a substituted lane (no live machine) type their watchdog arm, so
    /// the exit-hold twins pose trips without a live machine.
    pub(crate) fn joint_overload_cause(&self) -> Option<JointOverloadCause> {
        if let Some(cause) = self
            .live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::overload_cause)
        {
            return Some(cause);
        }
        #[cfg(test)]
        {
            if POSED_NO_PROGRESS_TRIP.with(|posed| posed.get()).is_some() {
                return Some(JointOverloadCause::FinishWatchdog);
            }
            if POSED_AUDIT_NO_PROGRESS_TRIP
                .with(|posed| posed.get())
                .is_some()
            {
                return Some(JointOverloadCause::AuditWatchdog);
            }
        }
        None
    }

    /// Whether this lane's machine began a Finish that still owns control.
    #[allow(dead_code)] // Staged Finish query; the driver reads the latched failure instead.
    pub(crate) fn joint_finish_begun(&self) -> bool {
        self.live.as_deref().is_some_and(|live| {
            live.joint_machine
                .as_ref()
                .is_some_and(|machine| machine.finish_begun())
        })
    }

    /// Latch a terminal Finish refusal noted by the driver. Keeps the first.
    pub(crate) fn note_joint_finish_failure(&mut self, reason: SemanticRefusal) {
        self.joint_finish_failure.get_or_insert(reason);
    }

    /// Arm the pre-machine Finish refusal seam (lane-flag test).
    #[cfg(test)]
    pub(crate) fn set_inject_pre_machine_for_test(&mut self, on: bool) {
        self.inject_pre_machine = on;
    }

    /// Request admission STOP, retaining this lane's original machine/Session.
    pub(crate) fn begin_joint_finish(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if let Some(scripted) = self.scripted_finish_begin {
            // A scripted error latches like a pre-machine refusal on
            // unfinished lanes; Ok runs the begun arm latch-free.
            if let Err(reason) = &scripted
                && !self.is_finished()
            {
                self.joint_finish_failure.get_or_insert(*reason);
            }
            return scripted;
        }
        let mut ran = false;
        let result =
            self.with_machine_owner(coordinator, true, |machine, lane, coordinator, io| {
                ran = true;
                machine.begin_finish_with_io(lane, coordinator, io)
            });
        if let Err(reason) = &result
            && !ran
            && !self.is_finished()
        {
            self.joint_finish_failure.get_or_insert(*reason);
        }
        result
    }

    /// No Session or scheduling owner escapes while bounded Finish is pending.
    pub(crate) fn poll_joint_finish(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.finish_poll_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self
            .scripted_finish_poll_queue
            .pop_front()
            .or(self.scripted_finish_poll)
        {
            // A publishing scripted poll completes a posed publication
            // when the test asks, as a real finish completes its own.
            if matches!(scripted, Ok(JointCommitProgress::Published(_)))
                && SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST.with(std::cell::Cell::get)
            {
                coordinator.complete_posed_joint_publication_for_test();
            }
            // A scripted error latches like a pre-machine refusal on
            // unfinished lanes; scripted progress runs latch-free.
            if let Err(reason) = &scripted
                && !self.is_finished()
            {
                self.joint_finish_failure.get_or_insert(*reason);
            }
            return scripted;
        }
        let mut ran = false;
        let result =
            self.with_machine_owner(coordinator, true, |machine, lane, coordinator, io| {
                ran = true;
                machine.poll_finish_with_io(lane, coordinator, io, budget)
            });
        if let Err(reason) = &result
            && !ran
            && !self.is_finished()
        {
            self.joint_finish_failure.get_or_insert(*reason);
        }
        result
    }

    pub(crate) fn service_joint(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.service_joint_with_acquisition(coordinator, mode, budget, None)
    }

    pub(crate) fn service_joint_with_acquisition(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.joint_service_calls += 1;
        }
        self.with_machine(coordinator, move |machine, lane, coordinator, io| {
            machine.service_with_io_and_acquisition(
                lane,
                coordinator,
                io,
                mode,
                budget,
                acquisition,
            )
        })
    }

    pub(crate) fn begin_joint_commit(
        &mut self,
        engine_changed: bool,
    ) -> Result<(), JointCommitRefusal> {
        #[cfg(test)]
        {
            self.joint_commit_begin_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self.scripted_joint_begin {
            return scripted;
        }
        let machine = self
            .live
            .as_deref_mut()
            .and_then(|live| live.joint_machine.as_mut())
            .ok_or(JointCommitRefusal::NotInitialized)?;
        machine.begin_commit(engine_changed)
    }

    /// The phase this lane's latched machine holds, for the stop gap.
    pub(crate) fn joint_latched_phase(&self) -> Option<&'static str> {
        #[cfg(test)]
        if let Some(posed) = self.scripted_latched_phase {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::latched_phase_label)
    }

    /// Running quanta this lane's machine abandoned and re-armed past.
    pub(crate) fn joint_running_rearms(&self) -> u32 {
        #[cfg(test)]
        if let Some(posed) = self.scripted_running_rearms {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .map_or(0, |machine| machine.running_rearms)
    }

    /// Why this lane's machine refused its last attempted running
    /// re-arm (`None` when none was attempted or the last one
    /// succeeded). The stop gap names the cause.
    pub(crate) fn joint_rearm_refusal(&self) -> Option<RunningRearmRefusal> {
        #[cfg(test)]
        if let Some(posed) = self.scripted_rearm_refusal {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(|machine| machine.rearm_refusal)
    }

    /// This lane's machine's retained audit-step preflight refusal
    /// code, if it latched on the audit itself refusing before it
    /// ran. The driver discloses it on the verbose-only diagnostic
    /// line.
    pub(crate) fn joint_audit_refusal(&self) -> Option<&'static str> {
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::audit_refusal)
    }

    /// Which audit conjunct disagreed with a mark, when the latched
    /// refusal is the subject check. The driver discloses it beside
    /// the code on the verbose-only diagnostic line.
    pub(crate) fn joint_audit_refusal_detail(&self) -> Option<&'static str> {
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::audit_refusal_detail)
    }

    /// Re-arm this lane's latched running machine past one transient
    /// refusal ([`LiveJointMachine::rearm_after_running_refusal`]).
    /// `None` when there is no live machine or the latch must stand.
    pub(crate) fn rearm_joint_after_running_refusal(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &str,
    ) -> Option<bool> {
        #[cfg(test)]
        if let Some(scripted) = self.scripted_joint_rearm.take() {
            return scripted;
        }
        let mut machine = self.live.as_deref_mut()?.joint_machine.take()?;
        let result = machine.rearm_after_running_refusal(self, coordinator, reason);
        self.live
            .as_deref_mut()
            .expect("the re-arm cannot extract its native owner")
            .joint_machine = Some(machine);
        result
    }

    pub(crate) fn poll_joint_commit(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.poll_joint_commit_with_acquisition(coordinator, budget, None)
    }

    pub(crate) fn poll_joint_commit_with_acquisition(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        if let Some(scripted) = self
            .scripted_commit_poll_queue
            .pop_front()
            .or(self.scripted_commit_poll)
        {
            // A scripted error never latches: the driver's
            // conversion owns the verdict for commit refusals.
            return scripted;
        }
        self.with_machine(coordinator, move |machine, lane, coordinator, io| {
            machine.poll_commit_with_io_and_acquisition(lane, coordinator, io, budget, acquisition)
        })
    }
}

#[cfg(test)]
mod binding_reservation_tests {
    use super::*;
    use crate::attach::capture::NativeDomainId;
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::identity::RetainedInventoryTarget;
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use crate::process::PidPin;
    use crate::semantic_capture::{Endpoint, Invalidation, InvalidationScope};
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SemanticResourcePool};
    use p11scope_ebpf_common::ImageIdentity;
    use std::sync::Arc;
    use std::time::Duration;

    fn watched_target() -> RetainedInventoryTarget {
        let pins = real_scan_pin(
            &std::env::current_exe().unwrap(),
            None,
            1,
            "binding-reservation-test",
        );
        pins.retain_inventory_target(PinnedObjectId(0)).unwrap()
    }

    /// Id lists built with the exact production shape
    /// (`filter_map(...).collect()`, as `current_instances` builds them),
    /// so capacities follow the pinned-toolchain growth law for real.
    fn growth_ids(base: u64, len: usize) -> Vec<InstanceId> {
        let partitions: Vec<(u64, Option<InstanceId>)> = (0..len as u64)
            .map(|offset| (base + offset, Some(InstanceId::from_raw(base + offset))))
            .collect();
        partitions.iter().filter_map(|(_, id)| *id).collect()
    }

    fn scripted_receipt(
        domain: NativeDomainId,
        cookie: u64,
        watched: &RetainedInventoryTarget,
        ids: Vec<InstanceId>,
    ) -> CurrentPartitionReceipt {
        CurrentPartitionReceipt::scripted(
            domain,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            Arc::new(PidPin::test_proc_only(4321)),
            Endpoint {
                object: PinnedObjectId(0),
                file_slot: 0,
                offset: 0x1200,
            },
            0,
            watched.share(),
            CompleteEpochs {
                local: 0,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            0,
            Instant::now() + Duration::from_secs(60),
            ids,
        )
    }

    fn scripted_invalidation(
        domain: NativeDomainId,
        cookie: u64,
        ids: Vec<InstanceId>,
    ) -> TickOutcome {
        TickOutcome::Invalidation(Invalidation::scripted(
            domain,
            InvalidationScope::InstancesRetired {
                image: ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 1,
                },
                file_slot: 0,
                ids,
            },
            None,
        ))
    }

    fn accumulator(domain: NativeDomainId, budgets: CollectedBudgets) -> CollectedReports {
        let pool = SemanticResourcePool::reference_limit(SEMANTIC_RESOURCE_LIMIT);
        let lease = pool
            .reserve(budgets.bytes)
            .expect("the test pool covers the computed budgets");
        CollectedReports::for_test(domain, budgets, lease).expect("exact test capacities")
    }

    /// The binder's up to four refresh receipts reach the stash after the
    /// reservation measured it, so the nested limit must carry an explicit
    /// binder margin: a saturated tick (1,024 receipts naming the full
    /// 4,096-id mint budget with growth-law capacities) plus four binder
    /// receipts re-naming that pool must still fit the production limit
    /// and merge. Count and per-receipt checks pass on both trees; only
    /// the cumulative nested limit distinguishes them.
    #[test]
    fn binding_nested_limit_covers_binder_receipts_at_saturation() {
        const PARTITIONS: usize = 1_024;
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let mut receipts = Vec::with_capacity(PARTITIONS + REFRESHES_PER_BIND);
        let mut next_id = 0u64;
        for index in 0..PARTITIONS {
            let len = if index < 819 {
                5
            } else if index == 819 {
                1
            } else {
                0
            };
            let ids = growth_ids(next_id, len);
            next_id += len as u64;
            if len == 5 {
                assert_eq!(
                    ids.capacity(),
                    8,
                    "the twin's saturation shape needs the pinned growth law"
                );
            }
            if len == 1 {
                assert_eq!(
                    ids.capacity(),
                    4,
                    "the twin's saturation shape needs the pinned growth law"
                );
            }
            receipts.push(scripted_receipt(
                domain,
                1_000 + index as u64,
                &watched,
                ids,
            ));
        }
        assert_eq!(
            next_id, MAX_INSTANCES as u64,
            "the saturated tick names the whole mint budget"
        );
        let mut binder_base = 0u64;
        for (slot, len) in [1_025usize, 1_025, 1_025, 1_021].iter().enumerate() {
            let ids = growth_ids(binder_base, *len);
            binder_base += *len as u64;
            receipts.push(scripted_receipt(domain, 2_000 + slot as u64, &watched, ids));
        }
        assert_eq!(binder_base, MAX_INSTANCES as u64);
        assert_eq!(receipts.len(), PARTITIONS + REFRESHES_PER_BIND);
        // The four binder receipts re-scan bound pairs, so overlap with
        // tick keys is honest; disjointness among the four follows from
        // the binder's distinct pairs.
        let binder_ids: usize = receipts[PARTITIONS..]
            .iter()
            .map(|receipt| receipt.instances().len())
            .sum();
        assert_eq!(binder_ids, MAX_INSTANCES);

        let budgets =
            collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("saturated budgets");
        assert_eq!(
            budgets.receipt_limit,
            PARTITIONS
                + REFRESHES_PER_BIND
                + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM
        );
        // The margin terms are load-bearing and exact: varying only the
        // watched bound must move the production nested limit by one
        // watched copy per tick receipt, exactly four per-receipt
        // allowances for the post-reservation binder receipts, and one
        // per post-snapshot interest headroom unit.
        let shifted =
            collected_budgets(PARTITIONS, 0, 0, watched_bound + 1_000, 0).expect("shifted budgets");
        assert_eq!(
            shifted.nested_limit - budgets.nested_limit,
            (PARTITIONS
                + REFRESHES_PER_BIND
                + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM)
                * 1_000
        );
        let measured: usize = receipts
            .iter()
            .map(|receipt| receipt.owned_storage_bytes().expect("a measurable receipt"))
            .sum();
        assert!(
            measured <= budgets.nested_limit,
            "a saturated tick plus 4 binder receipts must fit the nested limit: \
             measured={measured} limit={}",
            budgets.nested_limit
        );
        let mut reports = accumulator(domain, budgets);
        assert_eq!(
            reports.receipt_limit_for_test(),
            PARTITIONS
                + REFRESHES_PER_BIND
                + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM
        );
        assert!(
            receipts.iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= reports.nested_per_receipt_for_test())
            }),
            "every receipt passes the per-receipt sanity check"
        );
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(Vec::new(), receipts),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        reports
            .merge(batch)
            .expect("an honest saturated transaction must merge");
        assert_eq!(reports.nested_used_for_test(), measured);
    }

    /// Queued take-requested refresh interests join the receipt
    /// reservation: each drains into one receipt on the pass, so a
    /// burst the old formula ignored latched the merge. The boundary
    /// merge (partitions + binder + queued + post-snapshot headroom)
    /// must succeed; the headroom is unconditional headroom for gated
    /// post-snapshot creation.
    #[test]
    fn receipt_limit_covers_queued_refresh_interests() {
        use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
        const PARTITIONS: usize = 3;
        const QUEUED: usize = 5;
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets =
            collected_budgets(PARTITIONS, 0, 0, watched_bound, QUEUED).expect("queued budgets");
        assert_eq!(
            budgets.receipt_limit,
            PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM
        );
        let legacy = collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("legacy budgets");
        assert_eq!(
            legacy.receipt_limit,
            PARTITIONS + REFRESHES_PER_BIND + REFRESH_POST_SNAPSHOT_HEADROOM
        );
        let receipts: Vec<CurrentPartitionReceipt> =
            (0..PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM)
                .map(|index| scripted_receipt(domain, 1_000 + index as u64, &watched, Vec::new()))
                .collect();
        let mut reports = accumulator(domain, budgets);
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(Vec::new(), receipts),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        reports
            .merge(batch)
            .expect("the queued burst must merge, not latch");
    }

    /// Queued refresh interests need nested bytes, not just count room:
    /// each drains into a refresh receipt that re-scans its bound pair
    /// (overlap with tick keys is honest, as for binder receipts), so
    /// each needs a full per-receipt allowance of ids plus padding plus
    /// its own watched copy. A saturated tick plus a full queue of
    /// watched-copy receipts must fit the production nested limit and
    /// merge; without the queued term the same bytes refuse.
    #[test]
    fn binding_nested_limit_covers_queued_refresh_at_saturation() {
        use crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM;
        const PARTITIONS: usize = 1_024;
        const QUEUED: usize = 1_024;
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let mut receipts = Vec::with_capacity(PARTITIONS + QUEUED);
        let mut next_id = 0u64;
        for index in 0..PARTITIONS {
            let len = if index < 819 {
                5
            } else if index == 819 {
                1
            } else {
                0
            };
            let ids = growth_ids(next_id, len);
            next_id += len as u64;
            receipts.push(scripted_receipt(
                domain,
                1_000 + index as u64,
                &watched,
                ids,
            ));
        }
        assert_eq!(
            next_id, MAX_INSTANCES as u64,
            "the saturated tick names the whole mint budget"
        );
        // The queued interests re-scan bound pairs: overlap with tick
        // keys is honest, and each receipt still owns its own list,
        // padding and watched copy. Sized past the whole pre-fix
        // cumulative limit, so the old formula latches this burst.
        for index in 0..QUEUED {
            let base = (index as u64 * 512) % MAX_INSTANCES as u64;
            receipts.push(scripted_receipt(
                domain,
                3_000 + index as u64,
                &watched,
                growth_ids(base, 512),
            ));
        }
        assert_eq!(receipts.len(), PARTITIONS + QUEUED);
        let budgets =
            collected_budgets(PARTITIONS, 0, 0, watched_bound, QUEUED).expect("queued budgets");
        assert_eq!(
            budgets.receipt_limit,
            PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM
        );
        // The queued term is load-bearing and exact: varying only the
        // watched bound must move the production nested limit by one
        // watched copy per tick receipt, per binder allowance, per
        // queued interest, and per headroom unit.
        let shifted = collected_budgets(PARTITIONS, 0, 0, watched_bound + 1_000, QUEUED)
            .expect("shifted budgets");
        assert_eq!(
            shifted.nested_limit - budgets.nested_limit,
            (PARTITIONS + REFRESHES_PER_BIND + QUEUED + REFRESH_POST_SNAPSHOT_HEADROOM) * 1_000
        );
        let legacy = collected_budgets(PARTITIONS, 0, 0, watched_bound, 0).expect("legacy budgets");
        let measured: usize = receipts
            .iter()
            .map(|receipt| receipt.owned_storage_bytes().expect("a measurable receipt"))
            .sum();
        assert!(
            measured > legacy.nested_limit,
            "the queued burst must exceed the pre-fix byte limit, or the twin is vacuous: \
             measured={measured} legacy={}",
            legacy.nested_limit
        );
        assert!(
            measured <= budgets.nested_limit,
            "a saturated tick plus a full queued burst must fit the nested limit: \
             measured={measured} limit={}",
            budgets.nested_limit
        );
        let mut reports = accumulator(domain, budgets);
        assert!(
            receipts.iter().all(|receipt| {
                receipt
                    .owned_storage_bytes()
                    .is_some_and(|bytes| bytes <= reports.nested_per_receipt_for_test())
            }),
            "every receipt passes the per-receipt sanity check"
        );
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(Vec::new(), receipts),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        reports
            .merge(batch)
            .expect("an honest saturated transaction must merge");
        assert_eq!(reports.nested_used_for_test(), measured);
    }

    /// Merging batches accumulate their carried take-drain shed: a
    /// multi-tick pass discloses every tick's shed, never only the
    /// last one.
    #[test]
    fn merge_accumulates_take_refresh_shed() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("empty-tick budgets");
        let mut reports = accumulator(domain, budgets);
        for (shed, stale) in [(2u32, 4u32), (3u32, 1u32)] {
            let mut report = TickReport::scripted(Vec::new(), Vec::new());
            report.take_refresh_shed = shed;
            report.take_refresh_stale = stale;
            let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 0)
                .expect("a scripted batch respects lane bounds");
            reports.merge(batch).expect("quiet batches merge");
        }
        let carried = reports
            .batch
            .as_mut()
            .expect("the accumulator retains its batch")
            .take_refresh_shed();
        assert_eq!(carried, 5, "both ticks' shed accumulate");
        let stale = reports
            .batch
            .as_mut()
            .expect("the accumulator retains its batch")
            .take_refresh_stale();
        assert_eq!(stale, 5, "both ticks' stale counts accumulate");
    }

    /// The pending-Q merge carries the report's take-drain shed onto
    /// the accumulator like the batch merge does.
    #[test]
    fn merge_pending_q_carries_take_refresh_shed() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("empty-tick budgets");
        let mut reports = accumulator(domain, budgets);
        let mut report = TickReport::default();
        report.take_refresh_shed = 3;
        report.take_refresh_stale = 4;
        reports
            .merge_pending_q(domain, &mut report)
            .expect("a quiet pending report merges");
        let carried = reports
            .batch
            .as_mut()
            .expect("the accumulator retains its batch")
            .take_refresh_shed();
        assert_eq!(carried, 3, "the pending shed joins the accumulator");
        let stale = reports
            .batch
            .as_mut()
            .expect("the accumulator retains its batch")
            .take_refresh_stale();
        assert_eq!(stale, 4, "the pending stale count joins the accumulator");
    }

    /// Outcome-owned invalidation id lists count toward the same
    /// cumulative nested limit in `merge`: an over-bound invalidation
    /// batch refuses with the named storage reason, while an honest
    /// saturated shape binds with exact accounting.
    #[test]
    fn merge_measures_invalidation_id_bytes() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        // Sized past the whole limit including the post-snapshot
        // interest headroom: the over-bound shape must refuse.
        let heavy: Vec<TickOutcome> = (0..512u64)
            .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot * 1_024, 1_024)))
            .collect();
        let heavy_bytes: usize = heavy
            .iter()
            .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
            .sum();
        assert!(
            heavy_bytes > budgets.nested_limit,
            "the over-bound shape must exceed the whole nested limit: \
             {heavy_bytes} vs {}",
            budgets.nested_limit
        );
        let mut reports = accumulator(domain, budgets);
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(heavy, Vec::new()),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        assert_eq!(
            reports.merge(batch).unwrap_err(),
            SemanticRefusal::ProviderStorage
        );

        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let saturated: Vec<TickOutcome> = (0..MAX_INSTANCES as u64)
            .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot, 1)))
            .collect();
        let saturated_bytes: usize = saturated
            .iter()
            .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
            .sum();
        assert!(
            saturated_bytes <= reports.nested_limit_for_test(),
            "honest saturation (one id per outcome, the full mint budget) must fit: \
             {saturated_bytes} vs {}",
            reports.nested_limit_for_test()
        );
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(saturated, Vec::new()),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        reports
            .merge(batch)
            .expect("honest invalidation saturation must merge");
        assert_eq!(reports.nested_used_for_test(), saturated_bytes);
    }

    /// The pending-Q merge measures outcome-owned id lists exactly like
    /// `merge`: over-bound invalidations refuse, honest saturation binds.
    #[test]
    fn merge_pending_q_measures_invalidation_id_bytes() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        // Sized past the whole limit including the post-snapshot
        // interest headroom: the over-bound shape must refuse.
        let heavy: Vec<TickOutcome> = (0..512u64)
            .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot * 1_024, 1_024)))
            .collect();
        let heavy_bytes: usize = heavy
            .iter()
            .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
            .sum();
        assert!(
            heavy_bytes > budgets.nested_limit,
            "the over-bound shape must exceed the whole nested limit: \
             {heavy_bytes} vs {}",
            budgets.nested_limit
        );
        let mut reports = accumulator(domain, budgets);
        let mut report = TickReport::scripted(heavy, Vec::new());
        assert_eq!(
            reports.merge_pending_q(domain, &mut report).unwrap_err(),
            SemanticRefusal::ProviderStorage
        );

        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let saturated: Vec<TickOutcome> = (0..MAX_INSTANCES as u64)
            .map(|slot| scripted_invalidation(domain, slot, growth_ids(slot, 1)))
            .collect();
        let saturated_bytes: usize = saturated
            .iter()
            .map(|outcome| outcome.owned_storage_bytes().expect("measurable"))
            .sum();
        assert!(
            saturated_bytes <= reports.nested_limit_for_test(),
            "honest saturation (one id per outcome, the full mint budget) must fit: \
             {saturated_bytes} vs {}",
            reports.nested_limit_for_test()
        );
        let mut report = TickReport::scripted(saturated, Vec::new());
        reports
            .merge_pending_q(domain, &mut report)
            .expect("honest invalidation saturation must merge");
        assert_eq!(reports.nested_used_for_test(), saturated_bytes);
    }

    /// A disclosing tick batch must land its disclosure quadrant in
    /// the collected accumulator: the drained identity plus the
    /// router count snapshots. Dropping the incoming batch here
    /// loses drained-once disclosures for good.
    #[test]
    fn collected_merge_carries_reload_disclosure_quadrant() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let mut tick = TickReport::scripted(Vec::new(), Vec::new());
        tick.reload_not_excluded.push(ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 0x51,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        });
        tick.continued_across_global = 4;
        tick.joined_across_global = 2;
        let batch = SemanticBatch::from_tick_report(domain, tick, Vec::new(), 0)
            .expect("a scripted batch respects lane bounds");
        assert!(
            reports.merge(batch).expect("a disclosing batch merges"),
            "a batch with no awaiting floor completes the collection"
        );
        let kept = reports.batch.as_ref().expect("the accumulator is retained");
        assert_eq!(
            kept.reload_not_excluded().len(),
            1,
            "the collected union must keep the drained disclosure"
        );
        assert_eq!(kept.reload_not_excluded()[0].file_slot, 3);
        assert_eq!(
            kept.reload_not_excluded()[0].ids,
            vec![InstanceId::from_raw(1)]
        );
        assert_eq!(kept.continued_across_global(), 4);
        assert_eq!(kept.joined_across_global(), 2);
    }

    /// Control: a quiet batch merges nothing into the disclosure
    /// quadrant; the union carries, never invents.
    #[test]
    fn collected_merge_keeps_quiet_batch_quiet() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let batch = SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted(Vec::new(), Vec::new()),
            Vec::new(),
            0,
        )
        .expect("a scripted batch respects lane bounds");
        reports.merge(batch).expect("a quiet batch merges");
        let kept = reports.batch.as_ref().expect("the accumulator is retained");
        assert!(kept.reload_not_excluded().is_empty());
        assert_eq!(kept.continued_across_global(), 0);
        assert_eq!(kept.joined_across_global(), 0);
    }

    /// The pending-Q merge moves the same disclosure quadrant: the
    /// incoming report's drained identity and count snapshots join
    /// the accumulator, and the report is drained.
    #[test]
    fn pending_q_merge_carries_reload_disclosure_quadrant() {
        use crate::discovery::instances::{InstanceId, RELOAD_NOT_EXCLUDED_LABEL};

        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let mut pending = TickReport::scripted(Vec::new(), Vec::new());
        pending.reload_not_excluded.push(ReloadNotExcludedReport {
            label: RELOAD_NOT_EXCLUDED_LABEL,
            image: ImageIdentity {
                task_cookie: 0x51,
                exec_id: 7,
            },
            file_slot: 3,
            ids: vec![InstanceId::from_raw(1)],
        });
        pending.continued_across_global = 4;
        pending.joined_across_global = 2;
        assert!(
            reports
                .merge_pending_q(domain, &mut pending)
                .expect("a disclosing pending report merges"),
            "a report with no awaiting floor completes the collection"
        );
        assert!(
            pending.reload_not_excluded.is_empty(),
            "the union takes the pending quadrant"
        );
        assert_eq!(
            pending.continued_across_global, 0,
            "the union takes the pending snapshots"
        );
        assert_eq!(
            pending.joined_across_global, 0,
            "the union takes the pending snapshots"
        );
        let kept = reports.batch.as_ref().expect("the accumulator is retained");
        assert_eq!(
            kept.reload_not_excluded().len(),
            1,
            "the pending-Q union must keep the drained disclosure"
        );
        assert_eq!(kept.reload_not_excluded()[0].file_slot, 3);
        assert_eq!(
            kept.reload_not_excluded()[0].ids,
            vec![InstanceId::from_raw(1)]
        );
        assert_eq!(kept.continued_across_global(), 4);
        assert_eq!(kept.joined_across_global(), 2);
    }

    /// Control: a quiet pending report merges nothing into the
    /// disclosure quadrant.
    #[test]
    fn pending_q_merge_keeps_quiet_report_quiet() {
        let domain = NativeDomainId::mint();
        let watched = watched_target();
        let watched_bound = watched
            .retained_copy_allocation_charge()
            .expect("a measurable watched copy");
        let budgets = collected_budgets(0, 0, 0, watched_bound, 0).expect("unpartitioned budgets");
        let mut reports = accumulator(domain, budgets);
        let mut pending = TickReport::scripted(Vec::new(), Vec::new());
        reports
            .merge_pending_q(domain, &mut pending)
            .expect("a quiet pending report merges");
        let kept = reports.batch.as_ref().expect("the accumulator is retained");
        assert!(kept.reload_not_excluded().is_empty());
        assert_eq!(kept.continued_across_global(), 0);
        assert_eq!(kept.joined_across_global(), 0);
    }

    /// The pre-grant extension bound is an engineering limit: it may
    /// be raised, never lowered.
    #[test]
    fn pregrant_close_timeout_floor() {
        assert!(super::PREGRANT_CLOSE_TIMEOUT >= std::time::Duration::from_secs(2));
    }

    fn extend_open_inputs() -> super::PregrantExtendInputs {
        super::PregrantExtendInputs {
            pre_grant: true,
            journal_linked: true,
            failed: false,
            requested: false,
            attempted: 0,
            pending_h0: 0,
            begin_table_full_or_refused: false,
            hold_open: true,
            timed_out: false,
        }
    }

    /// F1: the wire-capacity bound closes at exactly RAW_CAPACITY —
    /// one row below extends, the bound itself closes.
    #[test]
    fn pregrant_extend_closes_at_raw_capacity() {
        let mut below = extend_open_inputs();
        below.attempted = super::RAW_CAPACITY - 1;
        assert!(
            super::should_extend(below),
            "one row below the wire bound extends"
        );
        let mut at = extend_open_inputs();
        at.attempted = super::RAW_CAPACITY;
        assert!(
            !super::should_extend(at),
            "the wire bound closes at exactly RAW_CAPACITY"
        );
    }

    /// Every other close conjunct is exact too: all green extends, any
    /// single red closes, and the H0 bound is exact like the wire one.
    #[test]
    fn pregrant_extend_conjoins_every_close_condition() {
        assert!(
            super::should_extend(extend_open_inputs()),
            "all green extends"
        );
        let mut red = extend_open_inputs();
        red.pre_grant = false;
        assert!(!super::should_extend(red), "a grant closes");
        let mut red = extend_open_inputs();
        red.journal_linked = false;
        assert!(!super::should_extend(red), "an unlinked lane closes");
        let mut red = extend_open_inputs();
        red.failed = true;
        assert!(!super::should_extend(red), "a failed collection closes");
        let mut red = extend_open_inputs();
        red.requested = true;
        assert!(!super::should_extend(red), "a request closes");
        let mut red = extend_open_inputs();
        red.pending_h0 = super::MAX_PENDING;
        assert!(
            !super::should_extend(red),
            "the H0 bound closes at exactly MAX_PENDING"
        );
        let mut red = extend_open_inputs();
        red.begin_table_full_or_refused = true;
        assert!(!super::should_extend(red), "a full table closes");
        let mut red = extend_open_inputs();
        red.hold_open = false;
        assert!(!super::should_extend(red), "no hold closes");
        let mut red = extend_open_inputs();
        red.timed_out = true;
        assert!(!super::should_extend(red), "an expired bound closes");
    }

    /// F4: the close reason names the first failing conjunct in
    /// `should_extend` order, splits Q from demand requests, and is
    /// `None` when the quantum would extend.
    #[test]
    fn pregrant_close_reason_names_first_failing_conjunct() {
        use super::PregrantCloseReason;
        assert_eq!(
            super::pregrant_close_reason(extend_open_inputs(), false),
            None,
            "an extending quantum names no close reason"
        );
        let mut red = extend_open_inputs();
        red.failed = true;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::Custody),
            "a failed collection loses custody"
        );
        let mut red = extend_open_inputs();
        red.requested = true;
        assert_eq!(
            super::pregrant_close_reason(red, true),
            Some(PregrantCloseReason::Q),
            "a finish Q names Q"
        );
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::Request),
            "a demand names request"
        );
        let mut red = extend_open_inputs();
        red.attempted = super::RAW_CAPACITY;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::RawCapacity),
            "the wire bound names RAW"
        );
        let mut red = extend_open_inputs();
        red.pending_h0 = super::MAX_PENDING;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::MaxPending),
            "the H0 bound names MAX_PENDING"
        );
        let mut red = extend_open_inputs();
        red.begin_table_full_or_refused = true;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::BeginTable),
            "a full table names the table"
        );
        let mut red = extend_open_inputs();
        red.hold_open = false;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::NoHold),
            "no hold names idleness"
        );
        let mut red = extend_open_inputs();
        red.timed_out = true;
        assert_eq!(
            super::pregrant_close_reason(red, false),
            Some(PregrantCloseReason::Timeout),
            "an expired bound names timeout"
        );
        // Order: an early conjunct wins over every later one.
        let mut red = extend_open_inputs();
        red.failed = true;
        red.requested = true;
        red.attempted = super::RAW_CAPACITY;
        red.pending_h0 = super::MAX_PENDING;
        red.begin_table_full_or_refused = true;
        red.hold_open = false;
        red.timed_out = true;
        assert_eq!(
            super::pregrant_close_reason(red, true),
            Some(PregrantCloseReason::Custody),
            "the first failing conjunct wins"
        );
    }

    /// A retained watchdog barrier decision hits only for its own
    /// stalled frame and frontier: a changed frame or a changed
    /// frontier misses and rescans instead of reusing a stale
    /// decision.
    #[test]
    fn watchdog_barrier_decision_invalidates_on_frame_or_frontier_change() {
        use super::WatchdogBarrierDecision;
        use crate::semantics_objects::journal::ConsumptionOrdinal;
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;
        let decision = WatchdogBarrierDecision {
            identity: RawQuantumIdentity::for_test(7),
            frontier: ConsumptionOrdinal::for_test(9),
            barrier: false,
        };
        assert_eq!(
            decision.matches(
                RawQuantumIdentity::for_test(7),
                ConsumptionOrdinal::for_test(9)
            ),
            Some(false),
            "the same frame and frontier hit"
        );
        assert_eq!(
            decision.matches(
                RawQuantumIdentity::for_test(8),
                ConsumptionOrdinal::for_test(9)
            ),
            None,
            "a changed frame rescans"
        );
        assert_eq!(
            decision.matches(
                RawQuantumIdentity::for_test(7),
                ConsumptionOrdinal::for_test(10)
            ),
            None,
            "a changed frontier rescans"
        );
        let barrier = WatchdogBarrierDecision {
            identity: RawQuantumIdentity::for_test(7),
            frontier: ConsumptionOrdinal::for_test(9),
            barrier: true,
        };
        assert_eq!(
            barrier.matches(
                RawQuantumIdentity::for_test(7),
                ConsumptionOrdinal::for_test(9)
            ),
            Some(true),
            "a retained barrier reuses too"
        );
    }
}
