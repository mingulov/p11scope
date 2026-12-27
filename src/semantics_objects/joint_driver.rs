//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Retained, bounded wire custody for one production Joint quantum.
//!
//! Raw custody is not admission, bootstrap or drain-binding authority.

use super::ledger::{ExistingReservation, LedgerGeneration};
use super::{
    ConsumptionOrdinal, EndpointClass, FaultEpoch, FaultReadError, JournalAdapter,
    JournalCollection, JournalGap, JournalIngestItem, JournalLimits, JournalNativeKey, OpenEntry,
    SealFailure, SessionDrainGrant, StagingLedger, end_agrees_with_begin, end_tail_function,
    endpoint_class,
};
use crate::attach::SessionDrainProducers;
use crate::attach::capture::NativeDomainId;
use crate::events::{
    BoundedRecordSource, DecodedEventRecord, EventDrain, LIVE_POLL_QUANTUM, RecordSource,
};
use crate::plan::AttachPlan;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal, SemanticResourceReserver,
};
use crate::semantics_objects::ObjectSemantics;
use p11scope_ebpf_common::ImageIdentity;
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use p11scope_ebpf_common::SlotSemantics;
use p11scope_ebpf_common::object_journal::{JournalRecord, ValidatedJournalBegin};
use p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "joint_driver/collected_call_origin.rs"]
mod collected_call_origin;

#[path = "joint_driver/bounded_collect.rs"]
mod bounded_collect;
#[path = "joint_driver/collect.rs"]
mod collect;
#[path = "joint_driver/h0.rs"]
mod h0;
#[path = "joint_driver/ingested.rs"]
mod ingested;
#[path = "joint_driver/intake.rs"]
mod intake;
#[path = "joint_driver/owner.rs"]
mod owner;
#[path = "joint_driver/polling.rs"]
mod polling;

#[path = "joint_driver/refusals.rs"]
mod refusals;
#[cfg(test)]
#[path = "joint_driver/test_collectors.rs"]
mod test_collectors;
#[path = "joint_driver/validation.rs"]
mod validation;
pub(crate) use ingested::*;
pub(crate) use refusals::*;

/// One distinct pending call source: the demand-admission trigger
/// facts for one (pid, image, provider slot), with its first-call
/// instant and the quantum's exact record count for it. First-seen
/// order; a plain snapshot, no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingCallSource {
    pub pid: u32,
    pub image: ImageIdentity,
    pub slot: u32,
    pub first_call_ns: u64,
    pub calls: u64,
}

/// Test-only ordinary record with the demand trigger facts posed:
/// pid, image ticket, provider slot and call instant. Everything
/// else is the wire default; no object tail.
#[cfg(test)]
pub(crate) fn decoded_record_for_test(
    pid: u32,
    cookie: u64,
    exec: u64,
    slot: u32,
    ts: u64,
) -> DecodedEventRecord {
    use p11scope_ebpf_common::{Event, EventRecord, InstanceContinuity};
    DecodedEventRecord {
        base: EventRecord {
            event: Event {
                pid_tgid: u64::from(pid) << 32,
                ts_ns: ts,
                slot,
                image: ImageIdentity {
                    task_cookie: cookie,
                    exec_id: exec,
                },
                ..Event::default()
            },
            continuity: InstanceContinuity::default(),
        },
        object: None,
        joint_resource: None,
    }
}

static NEXT_RAW_QUANTUM: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RawQuantumIdentity(u64);
impl RawQuantumIdentity {
    /// Test-only identity mint: cache-key twins need distinct
    /// identities without collecting quanta.
    #[cfg(test)]
    pub(crate) fn for_test(value: u64) -> Self {
        Self(value)
    }
}

/// Identity only, retained from an actual collected allocation. It cannot
/// ingest, claim, create evidence or dispose any history.
#[derive(Clone, Copy)]
pub(crate) struct CollectedLedgerBinding(LedgerGeneration);

impl CollectedLedgerBinding {
    pub(crate) fn matches_owner(&self, owner: &JointCaptureOwner) -> bool {
        owner.ledger().generation() == Some(self.0)
    }
}

/// Move-only identity linkage minted solely from the real final Raw's private
/// Capture Stop acknowledgement. It grants no seal, H3, loss bound or detach.
pub(crate) struct CollectedFinishAssociation {
    identity: RawQuantumIdentity,
    frontier: ConsumptionOrdinal,
    ledger: CollectedLedgerBinding,
    producers: SessionDrainProducers,
    capture: crate::semantic_capture::CollectedH0Owner,
    position: u64,
}

impl CollectedFinishAssociation {
    pub(crate) fn matches_disposed(
        &self,
        disposed: &super::joint_audit::DisposedJointQuantum,
        owner: &JointCaptureOwner,
        producers: &SessionDrainProducers,
    ) -> bool {
        self.identity == disposed.identity()
            && self.frontier == disposed.frontier()
            && self.ledger.matches_owner(owner)
            && self.producers.same_producers(producers)
    }

    pub(crate) fn matches_capture(
        &self,
        capture: &crate::semantic_capture::SemanticCapture,
        producers: &SessionDrainProducers,
    ) -> bool {
        self.producers.same_producers(producers) && capture.owns_collected_finish(self.capture)
    }
}

/// Original raw allocation and wire position, stamped only by the actual H0
/// allocator. Equal scalar positions from another raw allocation are foreign.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CollectedCallOrigin {
    quantum: RawQuantumIdentity,
    wire_index: usize,
    position: u64,
}
struct H0Origin {
    wire_index: usize,
    allocation: Option<CollectedCallOrigin>,
    quiet: bool,
}

pub(crate) struct H0Positions<'a> {
    quantum: RawQuantumIdentity,
    origins: &'a mut [H0Origin],
}

impl H0Positions<'_> {
    pub(crate) fn allocate(
        &mut self,
        index: usize,
        allocation: crate::semantic_capture::H0Allocation,
    ) -> CollectedCallOrigin {
        let original = &mut self.origins[index];
        assert!(original.allocation.is_none(), "H0 inputs delivered once");
        let origin = CollectedCallOrigin {
            quantum: self.quantum,
            wire_index: original.wire_index,
            position: allocation.ordinal(),
        };
        original.allocation = Some(origin);
        origin
    }
}

/// The collected quantum's unrecoverable-audit summary for the
/// coverage latch's first-cause record: the fault-cell read error
/// (if any) and whether a reader counter regressed, saturated, or
/// could not be read. Naming only; routing never reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CollectedQuantumAudit {
    pub(crate) fault_error: Option<super::FaultReadError>,
    pub(crate) counter_error: bool,
}

pub(crate) struct H0Delivery<'a> {
    pub(crate) records: &'a [DecodedEventRecord],
    pub(crate) failed: bool,
    /// The quantum audit proves the failure is unrecoverable: the fault
    /// cell itself is unreadable or saturated, so no later era can be
    /// proven either, or a reader counter regressed, saturated, or
    /// could not be read, so the lost-history bound is unprovable. Any
    /// other failure is a bounded per-quantum loss (exact
    /// malformed/discard deltas or an era move) that H0 fails scoped
    /// and recovers from; the failed quantum's own content still sheds.
    pub(crate) failed_permanent: bool,
    /// The unrecoverable-audit summary behind `failed_permanent`.
    pub(crate) audit: CollectedQuantumAudit,
    pub(crate) positions: H0Positions<'a>,
    pub(crate) birth_cut: Option<super::JournalBirthCut>,
    pub(crate) quantum: RawQuantumIdentity,
    /// How far the quantum read the ring; `None` when that is unknown.
    pub(crate) ring: Option<RingPassage>,
}

/// Where a bounded read of the EVENTS ring ends.
#[derive(Clone, Copy)]
pub(crate) enum EventsStop {
    /// The final producer position: no record may stand past it.
    AtQ(usize),
    /// As far as the hooks were checked; the producers go on writing.
    Checked(usize),
}

/// Positions of the EVENTS ring around one quantum. They only grow.
#[derive(Clone, Copy)]
pub(crate) struct RingPassage {
    /// The quantum's first record stands at or above this.
    pub(crate) begun_at: usize,
    /// All records written before the quantum began lie below this.
    pub(crate) produced_at_start: usize,
    /// The quantum, or one before it, read all records below this.
    pub(crate) consumed: usize,
}

/// Immutable resource provenance from the actual retained END projection.
/// It grants no attribution, H0 position, admission, birth or seal authority.
/// Only the collector below constructs one after pairing the actual decoded
/// END with its retained original BEGIN under one Session/native/EVENTS tuple.
#[derive(Clone, Copy)]
pub(crate) struct JointResourceOrigin {
    reservation: ExistingReservation,
    native: NativeDomainId,
    events: u64,
    invocation: (u64, u64),
}

impl JointResourceOrigin {
    pub(crate) fn invocation(&self) -> JournalNativeKey {
        self.invocation
    }
    pub(crate) fn matches_native(&self, native: NativeDomainId) -> bool {
        self.native == native
    }
    pub(super) fn reservation(&self) -> &ExistingReservation {
        &self.reservation
    }
    pub(super) fn matches_producers(&self, producers: &SessionDrainProducers) -> bool {
        self.native == producers.native_domain() && self.events == producers.events_id()
    }
}

impl std::fmt::Debug for JointResourceOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JointResourceOrigin(<private>)")
    }
}

/// One capture's joint owner: the capture's single journal adapter (with
/// its move-only reservation ledger) plus the capture's single object
/// model (with its retained history).
///
/// Raw collection ingests through the adapter; staged H8 opens, model
/// pending calls, staged H9 payloads and prospective key associations
/// all take tickets from the adapter's ledger; ledger-bearing
/// publications borrow that same ledger; seal delivery and projection
/// borrow the model. One ledger generation, one model, one census: a
/// release on one path frees allowance on the others, pended releases
/// flush at every ledger-bearing publication, and genuine adapter
/// origins survive the bridge into publication charges instead of
/// refusing as foreign generations. Move-only: parked/active transfer
/// moves the whole owner by value, preserving model/history identity.
/// Only ledger-bearing production publications share this ledger: the
/// ledger-less publish twin and standalone scene adapters keep their
/// own ledgers for tests. The staged H3 seal tick borrows the model;
/// publications borrow the ledger. Gating transfer on genuine stopped-A
/// completion is a separate carry; no transfer runs here.
pub(crate) struct JointCaptureOwner {
    // Field order is load-bearing: Rust drops fields in declaration
    // order, so the model (with its retained history) drops before
    // the adapter's ledger refunds its charges. Live model bytes stay
    // accounted until the storage itself is gone; declaring the
    // adapter first would refund the ledger while model storage is
    // still alive (transient underaccounting at teardown).
    model: ObjectSemantics,
    adapter: JournalAdapter,
    // The ingest-break void's own original failure (the fenced loss's
    // preserve/fence effects) with the storage it prepaid. The next
    // ingested audit frame carries it as that frame's raw failure;
    // until then the lease stays charged. Declared after the adapter:
    // it holds no ledger charge, only a pool lease and the failure's
    // own buffers.
    pending_void: Option<PendingVoid>,
    // A started but not yet published void: the fenced failure and its
    // prepaid lease wait here while the machine drives the reservation
    // sweep one credit at a time. Publication into `pending_void`
    // waits for sweep completion, as does collection.
    void_cleanup: Option<PendingVoid>,
    /// The last void's scope (stream or scoped), set by every void
    /// that ran: the Idle caller takes it to decide the follow-up
    /// disposal (a scoped void's stuck feeds were already discarded
    /// by the re-arm, so nothing more disposes; a stream void strands
    /// staged calls across the wiped history). Cleared on take.
    last_void_scope: Option<JointVoidScope>,
}

/// Which history one void ended: the whole stream (ingest break) or
/// one stuck session (watchdog scoped break).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum JointVoidScope {
    Stream,
    Scoped,
}

/// Progress of one bounded void call.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RecoveryProgress {
    /// The void finished: whether the lane was voided.
    Done(bool),
    /// Budget exhausted mid-recovery: call again next tick to resume
    /// (custody and cursors persist; nothing double-applies).
    Yielded,
}

/// A void's original failure and the lease that paid for it.
pub(crate) struct PendingVoid {
    pub(crate) failure: SealFailure,
    pub(crate) bytes: usize,
    pub(crate) lease: ResourceLease,
}

#[cfg(test)]
#[path = "tests/raw_disposition_tests.rs"]
mod raw_disposition_tests;

#[cfg(test)]
#[path = "joint_driver/tests.rs"]
mod tests;
