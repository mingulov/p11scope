//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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

impl JointCaptureOwner {
    /// Move the fixture's genuine sealed history and original ledger together.
    /// This test seam neither constructs a domain nor registers model authority.
    #[cfg(test)]
    pub(crate) fn from_existing_parts_for_test(
        adapter: JournalAdapter,
        model: ObjectSemantics,
    ) -> Self {
        Self {
            model,
            adapter,
            pending_void: None,
            void_cleanup: None,
            last_void_scope: None,
        }
    }

    /// Build the capture's owner over the registry's existing pool: the
    /// adapter takes policy limits with the pool's reserver behind its
    /// ledger, and the model starts empty. The ledger's table storage
    /// stays lazy: the first charge reserves it before allocating, so
    /// construction itself never refuses.
    pub(crate) fn new(limits: JournalLimits, reserver: SemanticResourceReserver) -> Self {
        Self {
            model: ObjectSemantics::new(),
            adapter: JournalAdapter::with_ledger(limits, StagingLedger::with_resources(reserver)),
            pending_void: None,
            void_cleanup: None,
            last_void_scope: None,
        }
    }

    /// Disjoint mutable access to the capture's adapter and model: the
    /// staged seal tick wires both at once, and H9 delivery runs model
    /// calls against the adapter's mutable ledger. Splitting through
    /// the owner keeps the one-ledger/one-model identity that separate
    /// whole-owner borrows cannot lend simultaneously.
    #[cfg_attr(not(test), allow(dead_code))] // Seal-tick/H9 wiring borrows the owner once those lanes land.
    pub(crate) fn parts(&mut self) -> (&mut JournalAdapter, &mut ObjectSemantics) {
        (&mut self.adapter, &mut self.model)
    }

    /// A0 lens (R4): the capture's object model.
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::ModelLens {
        self.model.memory_lens()
    }

    /// The capture's one journal adapter (read side): raw collection
    /// binds producers and ingests through this identity.
    #[cfg_attr(not(test), allow(dead_code))] // Raw collection through the owner arrives with the capture lane.
    pub(crate) fn adapter(&self) -> &JournalAdapter {
        &self.adapter
    }

    /// The capture's one journal adapter (collection side).
    #[cfg_attr(not(test), allow(dead_code))] // Raw collection through the owner arrives with the capture lane.
    pub(crate) fn adapter_mut(&mut self) -> &mut JournalAdapter {
        &mut self.adapter
    }

    /// The capture's one reservation ledger (read side): the adapter's
    /// ledger, which every ledger-bearing publication shares.
    #[cfg_attr(not(test), allow(dead_code))] // Projection-side reads arrive with the seal tick.
    pub(crate) fn ledger(&self) -> &StagingLedger {
        self.adapter.ledger()
    }

    /// The capture's one reservation ledger (charge side): every
    /// ledger-bearing production publication borrows this, never a
    /// second ledger on that path.
    pub(crate) fn ledger_mut(&mut self) -> &mut StagingLedger {
        self.adapter.ledger_mut()
    }

    /// The storage a void prepays (`raw_disposition_storage_bound`).
    #[cfg(test)]
    pub(crate) fn void_storage_bound_for_test(&self) -> Option<usize> {
        super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
    }

    /// End Joint after a linked stream broke while ingesting (not by a
    /// raw disposal), so S1 can continue. The break may leave staged
    /// custody across the hole, so the lane is first brought to exactly
    /// the state a fenced loss leaves: staged unbounded abandonments
    /// preserved as permanent refusals, the consumed history fenced on
    /// every domain, all staged custody voided, the stream invalidated —
    /// but no key refused. The void delivers as fenced
    /// `IngestBreakLoss` fallback: staged calls replay as unknown-key
    /// rows, and later seals re-prove above the recorded fence;
    /// receipts cut below it never resume. The next collect then
    /// re-syncs above the fence,
    /// like any unlocalized loss. Both branches slice through the
    /// budget with resumable cursors and resume next tick when it
    /// exhausts. A watchdog scoped break takes the same path
    /// narrowed to its stuck session (fence, wipe and failure scope
    /// only; no invalidation, no re-sync, no global cut), and a
    /// stream break subsumes any pending scoped one. The void's
    /// storage is prepaid from the ledger's reserver as in
    /// `dispose_without_ingest`; a refusal keeps the fail-closed
    /// refusal and (for scoped breaks) the pending scope for retry.
    /// Returns whether the lane was voided; the caller then records
    /// the void's own gap ([`INGEST_BREAK_VOID_GAP`]) and takes the
    /// void's scope for the follow-up disposal.
    pub(crate) fn void_ingest_break(&mut self) -> Result<bool, RawQuantumRefusal> {
        let started = self.start_void_ingest_break()?;
        if started {
            while !self.poll_void_cleanup(64).0 {}
        }
        Ok(started)
    }

    /// Start the ingest-break void, resumably. A stream void fences
    /// and invalidates at once, holds the fenced failure and its
    /// prepaid lease in `void_cleanup`, and starts the reservation
    /// sweep; a scoped void only begins its sliced recovery (fence,
    /// wipe and preserve work run in `poll_void_cleanup` slices).
    /// Returns whether a void started. A stream break aborts any
    /// scoped recovery in progress (its lease refunds on drop; the
    /// stream void subsumes the partial work) and subsumes any
    /// pending scoped break. Publication into `pending_void` waits
    /// for `poll_void_cleanup` to complete, as does collection.
    pub(crate) fn start_void_ingest_break(&mut self) -> Result<bool, RawQuantumRefusal> {
        if self.adapter.invalidated
            || self.adapter.stopped
            || self.adapter.consumed_through == u64::MAX
        {
            return Ok(false);
        }
        // A stream break aborts any scoped recovery in progress (its
        // lease refunds on drop; the stream void below subsumes the
        // partial fence/wipe/preserve work) and, after the same
        // preflight, subsumes any pending scoped break. The machine
        // never reaches here with a recovery standing (Voiding
        // always completes first), so the abort only defends
        // non-machine callers; the bounded test seam carries the
        // lane's lease-resizing takeover instead.
        if self.adapter.stream_broken {
            self.adapter.scoped_recovery = None;
            let bytes =
                super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
                    .ok_or(RawQuantumRefusal::Capacity)?;
            let lease = self
                .adapter
                .ledger
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map_err(RawQuantumRefusal::Resource)?;
            self.adapter.drop_scoped_break();
            let failure = self
                .adapter
                .void_ingest_break_start(&mut self.model, INGEST_BREAK_VOID_GAP);
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter.last_audit_failure = Some(self.adapter.consumed_through);
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.void_cleanup = Some(PendingVoid {
                failure,
                bytes,
                lease,
            });
            if !self.adapter.ledger.h8_void_pending() {
                self.publish_void_cleanup();
            }
            return Ok(true);
        }
        // Resume a scoped recovery in progress, or begin one from the
        // pending break. Observe the pending break while prepaying: a
        // refused preflight keeps the scope for retry instead of
        // dropping it, and neither break runs twice. Slices run in
        // `poll_void_cleanup`; the scope records at completion.
        if self.adapter.scoped_recovery.is_some() {
            return Ok(true);
        }
        if !self.adapter.scoped_break_pending() {
            return Ok(false);
        }
        let bytes = super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
            .ok_or(RawQuantumRefusal::Capacity)?;
        let lease = self
            .adapter
            .ledger
            .resource_reserver()
            .ok_or(RawQuantumRefusal::ForeignLedger)?
            .reserve(bytes)
            .map_err(RawQuantumRefusal::Resource)?;
        // The lease exists: take the break the peek observed.
        let Some(break_scope) = self.adapter.take_scoped_break() else {
            // The peek held Some single-threaded; refund rather
            // than void without a scope if that ever changes.
            drop(lease);
            return Ok(false);
        };
        let upper = self.adapter.consumed_through;
        let recovery = self
            .adapter
            .begin_scoped_recovery(break_scope, upper, bytes, lease);
        self.adapter.scoped_recovery = Some(recovery);
        Ok(true)
    }

    /// Drive the started void for at most `units` leaf units: the
    /// stream void's reservation sweep, or one scoped recovery's
    /// slices. Returns whether the void completed (and published)
    /// and the units spent.
    pub(crate) fn poll_void_cleanup(&mut self, units: usize) -> (bool, usize) {
        if self.adapter.scoped_recovery.is_some() {
            let mut budget = units;
            let mut recovery = self
                .adapter
                .scoped_recovery
                .take()
                .expect("a scoped recovery stands while polled");
            let done = loop {
                if budget == 0 {
                    break false;
                }
                let (adapter, model) = self.parts();
                if adapter.recover_scoped_slice(model, &mut recovery, &mut budget) {
                    break true;
                }
            };
            let spent = units - budget;
            if !done {
                self.adapter.scoped_recovery = Some(recovery);
                return (false, spent);
            }
            self.finish_scoped_recovery(recovery);
            return (true, spent);
        }
        if self.void_cleanup.is_none() {
            return (true, 0);
        }
        let (done, spent) = self.adapter.void_ingest_break_poll(units);
        if done {
            self.publish_void_cleanup();
        }
        (done, spent)
    }

    /// Whether a started void still owns sweep or recovery work.
    pub(crate) fn void_cleanup_pending(&self) -> bool {
        self.void_cleanup.is_some() || self.adapter.scoped_recovery.is_some()
    }

    /// Whether a sliced scoped recovery stands: its Voiding visits
    /// charge per entry against the tick budget (so collection
    /// behind it sees the honest remainder), while stream sweeps
    /// keep the coarse visit credit.
    pub(crate) fn scoped_recovery_pending(&self) -> bool {
        self.adapter.scoped_recovery.is_some()
    }

    /// Publish a completed void cleanup into `pending_void`, merging
    /// fences exactly as the synchronous void did.
    fn publish_void_cleanup(&mut self) {
        let Some(cleanup) = self.void_cleanup.take() else {
            return;
        };
        self.carry_pending_void(cleanup.failure, cleanup.bytes, cleanup.lease);
    }

    /// Complete a sliced scoped recovery: build its failure (stuck
    /// domains only; no watermark, no invalidation, no global cut),
    /// record the scoped scope, and carry the void. A stream
    /// recovery completes with the fence-all scope, the stream
    /// watermark and the stream scope instead. Mirrors the
    /// completion tail of [`Self::void_ingest_break_bounded`]; keep
    /// the two in sync.
    fn finish_scoped_recovery(&mut self, recovery: super::ScopedRecovery) {
        if recovery.stream {
            // The fence-all phase accumulated every domain in key
            // order; the failure scopes them without re-sorting.
            let failure = SealFailure {
                take_failed: None,
                scope: super::SealFailureScope::AffectedDomains(recovery.stream_scope),
                gap: INGEST_BREAK_VOID_GAP,
                effects: recovery.effects,
                h3_voided: None,
                fence: Some(recovery.upper),
            };
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter.last_audit_failure = Some(self.adapter.consumed_through);
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.carry_pending_void(
                failure,
                recovery.bytes,
                recovery
                    .lease
                    .expect("a break void carries its prepaid lease"),
            );
            return;
        }
        let mut domains: Vec<crate::semantics_objects::ObjectDomain> = recovery
            .scope
            .domains
            .iter()
            .filter_map(|key| {
                self.adapter.keys.get(key).map(|state| {
                    crate::semantics_objects::ObjectDomain::sealed(&super::JournalDomainProof {
                        key: *key,
                        era: state.era,
                    })
                })
            })
            .collect();
        domains.sort();
        domains.dedup();
        let failure = SealFailure {
            take_failed: None,
            scope: super::SealFailureScope::AffectedDomains(domains),
            gap: INGEST_BREAK_VOID_GAP,
            effects: recovery.effects,
            h3_voided: None,
            fence: Some(recovery.upper),
        };
        self.last_void_scope = Some(JointVoidScope::Scoped);
        self.carry_pending_void(
            failure,
            recovery.bytes,
            recovery
                .lease
                .expect("a break void carries its prepaid lease"),
        );
    }

    /// Drive one bounded void call through the caller's budget: the
    /// test seam over the start/poll void. On
    /// [`RecoveryProgress::Done`] the caller records the void's own
    /// gap ([`INGEST_BREAK_VOID_GAP`]) and takes the void's scope for
    /// the follow-up disposal; on `Yielded` it yields without
    /// collecting and resumes next tick. Production (the machine)
    /// uses [`Self::start_void_ingest_break`] plus
    /// [`Self::poll_void_cleanup`] and yields through its phases.
    #[cfg(test)]
    pub(crate) fn void_ingest_break_bounded(
        &mut self,
        budget: &mut usize,
    ) -> Result<RecoveryProgress, RawQuantumRefusal> {
        // A deferred adapter rejection (an unlocalized raw refusal not
        // yet driven by its negative frame, or one whose frame was
        // abandoned) finishes first under this budget: no collection
        // runs over half-refused staging. Its result waits for its frame.
        if self.adapter.rejection_pending() {
            let (adapter, model) = self.parts();
            if !adapter.drive_rejections(model, budget) {
                return Ok(RecoveryProgress::Yielded);
            }
        }
        if self.adapter.invalidated
            || self.adapter.stopped
            || self.adapter.consumed_through == u64::MAX
        {
            return Ok(RecoveryProgress::Done(false));
        }
        // A fresh stream break aborts any recovery in progress (its
        // lease refunds on drop; the stream void below subsumes the
        // partial fence/wipe/preserve work) and, after the same
        // preflight, subsumes any pending scoped break. An
        // in-progress stream recovery resumes instead: its break
        // flag stays set until the re-sync clears it (as before),
        // so resumption keys off the standing recovery, and the
        // invalidated short-circuit above plus the re-sync keep a
        // completed void from restarting.
        if self.adapter.stream_broken {
            let resuming =
                matches!(self.adapter.scoped_recovery, Some(ref recovery) if recovery.stream);
            if !resuming {
                // A model-domain retirement the aborted recovery left
                // mid-rows still completes first (its refusal already
                // published), and the effects it already applied ride
                // the stream void's failure (they happened; their
                // consumers must see them). The partial fence/wipe work
                // is subsumed as before. The carried effects are paid
                // on top of the stream void's own bound.
                // Resize the aborted recovery's own lease before taking:
                // only the shortfall is charged (the replacement never
                // needs both leases at once), and a refusal hands the
                // held lease back so the aborted recovery (its applied
                // effects and its lease) stands for the retry.
                let carried_len = self
                    .adapter
                    .scoped_recovery
                    .as_ref()
                    .map_or(0, |aborted| aborted.effects.effects.len());
                let carried_bytes = carried_len
                    .checked_mul(2)
                    .and_then(|slots| {
                        slots.checked_mul(size_of::<crate::semantics_objects::ObjectEffect>())
                    })
                    .ok_or(RawQuantumRefusal::Capacity)?;
                let bytes =
                    super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
                        .and_then(|bytes| bytes.checked_add(carried_bytes))
                        .ok_or(RawQuantumRefusal::Capacity)?;
                let held = self
                    .adapter
                    .scoped_recovery
                    .as_mut()
                    .and_then(|aborted| aborted.lease.take());
                let Some(reserver) = self.adapter.ledger.resource_reserver() else {
                    if let Some(aborted) = self.adapter.scoped_recovery.as_mut() {
                        aborted.lease = held;
                    }
                    return Err(RawQuantumRefusal::ForeignLedger);
                };
                let lease = match reserver.resize(held, bytes) {
                    Ok(lease) => lease,
                    Err((held, refusal)) => {
                        if let Some(aborted) = self.adapter.scoped_recovery.as_mut() {
                            aborted.lease = held;
                        }
                        return Err(RawQuantumRefusal::Resource(refusal));
                    }
                };
                let (standing, carried) = match self.adapter.scoped_recovery.take() {
                    Some(aborted) => (aborted.model_retire, aborted.effects),
                    None => (None, super::ObjectEffects::default()),
                };
                self.adapter.drop_scoped_break();
                let upper = self.adapter.consumed_through;
                let mut recovery = self.adapter.begin_stream_recovery(upper, bytes, lease);
                recovery.model_retire = standing;
                recovery.effects = carried;
                self.adapter.scoped_recovery = Some(recovery);
            }
        }
        // Resume a recovery in progress (scoped or stream), or start
        // one from the pending break. Observe the pending break
        // while prepaying: a refused preflight keeps the scope for
        // retry instead of dropping it, and neither break runs
        // twice.
        let mut recovery = match self.adapter.scoped_recovery.take() {
            Some(recovery) => recovery,
            None => {
                if !self.adapter.scoped_break_pending() {
                    // No void stands: spend the tick's budget on owed
                    // taint-overflow marks so they always drain, then
                    // report idle only once nothing is owed.
                    if self.adapter.has_taint_overflow_pending() {
                        if self.adapter.drain_taint_overflow_slice(budget) {
                            return Ok(RecoveryProgress::Done(false));
                        }
                        return Ok(RecoveryProgress::Yielded);
                    }
                    return Ok(RecoveryProgress::Done(false));
                }
                let bytes =
                    super::joint_audit::raw_disposition_storage_bound(&self.adapter, &self.model)
                        .ok_or(RawQuantumRefusal::Capacity)?;
                let lease = self
                    .adapter
                    .ledger
                    .resource_reserver()
                    .ok_or(RawQuantumRefusal::ForeignLedger)?
                    .reserve(bytes)
                    .map_err(RawQuantumRefusal::Resource)?;
                // The lease exists: take the break the peek observed.
                let Some(break_scope) = self.adapter.take_scoped_break() else {
                    // The peek held Some single-threaded; refund rather
                    // than void without a scope if that ever changes.
                    drop(lease);
                    return Ok(RecoveryProgress::Done(false));
                };
                let upper = self.adapter.consumed_through;
                self.adapter
                    .begin_scoped_recovery(break_scope, upper, bytes, lease)
            }
        };
        // Drive slices until the budget exhausts or the recovery
        // completes. A scoped void fails exactly its stuck domains;
        // the re-arm already discarded their heads, so delivery
        // replays nothing (verifying empty against empty) and closes
        // the feeds for reseed. Healthy domains are outside the
        // failure's scope and seal through it; no watermark, no
        // invalidation, no global cut. A stream recovery fails every
        // domain its fence-all phase visited instead.
        loop {
            if *budget == 0 {
                self.adapter.scoped_recovery = Some(recovery);
                return Ok(RecoveryProgress::Yielded);
            }
            let (adapter, model) = self.parts();
            if adapter.recover_scoped_slice(model, &mut recovery, budget) {
                break;
            }
        }
        if recovery.stream {
            // The fence-all phase accumulated every domain in key
            // order; the failure scopes them without re-sorting.
            let failure = SealFailure {
                take_failed: None,
                scope: super::SealFailureScope::AffectedDomains(recovery.stream_scope),
                gap: INGEST_BREAK_VOID_GAP,
                effects: recovery.effects,
                h3_voided: None,
                fence: Some(recovery.upper),
            };
            // The stream watermark breaks absence/attach chains
            // stream-wide; scoped voids must not set it.
            self.adapter.last_audit_failure = Some(self.adapter.consumed_through);
            self.last_void_scope = Some(JointVoidScope::Stream);
            self.carry_pending_void(
                failure,
                recovery.bytes,
                recovery
                    .lease
                    .expect("a break void carries its prepaid lease"),
            );
            return Ok(RecoveryProgress::Done(true));
        }
        let mut domains: Vec<crate::semantics_objects::ObjectDomain> = recovery
            .scope
            .domains
            .iter()
            .filter_map(|key| {
                self.adapter.keys.get(key).map(|state| {
                    crate::semantics_objects::ObjectDomain::sealed(&super::JournalDomainProof {
                        key: *key,
                        era: state.era,
                    })
                })
            })
            .collect();
        domains.sort();
        domains.dedup();
        let failure = SealFailure {
            take_failed: None,
            scope: super::SealFailureScope::AffectedDomains(domains),
            gap: INGEST_BREAK_VOID_GAP,
            effects: recovery.effects,
            h3_voided: None,
            fence: Some(recovery.upper),
        };
        self.last_void_scope = Some(JointVoidScope::Scoped);
        self.carry_pending_void(
            failure,
            recovery.bytes,
            recovery
                .lease
                .expect("a break void carries its prepaid lease"),
        );
        Ok(RecoveryProgress::Done(true))
    }

    /// Keep the void's abandonment (sessions Uncertain(OutcomeLost),
    /// views and objects retired, bootstrap voided) for the next
    /// audit frame's consumers. The next audit frame (ingested or
    /// disposed) takes the void in a slot of its own, and every void
    /// needs a re-sync and an ingest first, so an older void is always
    /// delivered before a newer one can apply. Should that ever
    /// change, the guard below keeps the first void's failure but
    /// raises its fence and unions its scope, so the delivered void
    /// covers both breaks.
    fn carry_pending_void(
        &mut self,
        failure: SealFailure,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) {
        match self.pending_void.as_mut() {
            Some(pending) => {
                pending.failure.fence = pending.failure.fence.max(failure.fence);
                pending.failure.merge_scope_from(&failure);
            }
            None => {
                self.pending_void = Some(PendingVoid {
                    failure,
                    bytes,
                    lease,
                });
            }
        }
    }

    /// Take the last void's scope, if a void ran: the Idle caller uses
    /// it to decide the follow-up disposal (scoped voids strand
    /// nothing more; stream voids strand staged calls across the wiped
    /// history). Cleared on take.
    pub(crate) fn take_last_void_scope(&mut self) -> Option<JointVoidScope> {
        self.last_void_scope.take()
    }

    /// Record a watchdog scoped break after a running quantum was
    /// abandoned: each member is (caller, domain tag, image
    /// cookie/exec, router). The next running Idle collect consumes it
    /// with a scoped void (stuck session plus seal-barring unbound
    /// staging) instead of a stream void. A stopped adapter takes
    /// nothing (the void refuses it anyway).
    pub(crate) fn break_scoped_after_running_abandon(
        &mut self,
        members: &[(u32, u64, (u64, u64), u64)],
    ) {
        if !self.adapter.stopped {
            self.adapter.break_scoped_for_watchdog(members);
        }
    }

    /// Take the void's failure for an audit frame's raw slot.
    pub(crate) fn take_pending_void(&mut self) -> Option<PendingVoid> {
        self.pending_void.take()
    }

    /// The void failure still awaiting its audit frame.
    #[cfg(test)]
    pub(crate) fn pending_void_for_test(&self) -> Option<&SealFailure> {
        self.pending_void.as_ref().map(|pending| &pending.failure)
    }

    /// The bytes the pending void prepaid for its failure buffers.
    #[cfg(test)]
    pub(crate) fn pending_void_bytes_for_test(&self) -> Option<usize> {
        self.pending_void.as_ref().map(|pending| pending.bytes)
    }

    /// Whether the pending void's lease charges exactly `bytes`.
    #[cfg(test)]
    pub(crate) fn pending_void_lease_is_exactly_for_test(&self, bytes: usize) -> bool {
        let Some(reserver) = self.adapter.ledger.resource_reserver() else {
            return false;
        };
        self.pending_void.as_ref().is_some_and(|pending| {
            reserver.covers(&pending.lease, bytes) && !reserver.covers(&pending.lease, bytes + 1)
        })
    }

    /// The capture's one object model, with its retained history (read
    /// side): seal delivery and projection borrow this identity.
    #[cfg_attr(not(test), allow(dead_code))] // Seal delivery borrows the owner once the tick lands.
    pub(crate) fn model(&self) -> &ObjectSemantics {
        &self.model
    }

    /// The capture's one object model (seal-tick side).
    #[cfg_attr(not(test), allow(dead_code))] // The staged seal tick owns the model's write side.
    pub(crate) fn model_mut(&mut self) -> &mut ObjectSemantics {
        &mut self.model
    }
}

impl std::fmt::Debug for JointCaptureOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JointCaptureOwner(<retained>)")
    }
}

struct RawInvocation {
    begin: ValidatedJournalBegin,
    reservation: ExistingReservation,
    terminal: bool,
    poisoned: bool,
    owns_raw: bool,
}

type ResourceContext<'a> = (
    &'a mut StagingLedger,
    &'a BTreeMap<JournalNativeKey, OpenEntry>,
    &'a SessionDrainProducers,
    &'a BTreeSet<(u64, u64)>,
    &'a BTreeMap<((u64, u64), JournalNativeKey), u32>,
);

/// One bounded original poll. Neither the wire buffer nor its audit establishes
/// key, birth, drain-binding or H3 authority. The charge remains owned until the
/// complete quantum (including H0's physical ordinary copy) is disposed.
struct RawCuts {
    start: crate::events::EventsConsumptionCut,
    end: Option<crate::events::EventsConsumptionCut>,
    poll: Option<crate::events::DispatchPoll>,
    birth: super::JournalBirthCut,
}

/// Fixed provenance moved from the one original raw allocation. Its collection
/// and cuts never acquire a scalar constructor or a second retained wire copy.
pub(super) struct RawProvenance {
    identity: RawQuantumIdentity,
    collection: JournalCollection,
    producers: SessionDrainProducers,
    ledger: LedgerGeneration,
    cuts: Option<RawCuts>,
}

impl RawProvenance {
    pub(super) fn identity(&self) -> RawQuantumIdentity {
        self.identity
    }

    pub(super) fn matches_ledger(&self, ledger: &StagingLedger) -> bool {
        ledger.generation() == Some(self.ledger)
    }

    pub(super) fn collection(&self) -> &JournalCollection {
        &self.collection
    }

    pub(super) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        if !self.producers.same_producers(producers)
            || !adapter
                .resource_producers
                .as_ref()
                .is_some_and(|own| own.same_producers(producers))
            || self.cuts.as_ref().is_some_and(|cuts| {
                !producers.matches_events(cuts.start.events())
                    || cuts
                        .end
                        .as_ref()
                        .is_some_and(|end| !producers.matches_events(end.events()))
            })
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if adapter.ledger.generation() != Some(self.ledger) {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        Ok(())
    }
}

/// Actual original ingestion, before H3 is taken or an audit is constructed.
/// Move-only; the frontier remains the one observed at this ingest even after
/// the adapter consumes a later quantum.
pub(crate) struct IngestedRaw {
    raw: RawProvenance,
    frontier: ConsumptionOrdinal,
}

/// Present-state S1 bookkeeping for ONE exact immutable admission. This is
/// not an ingress receipt, a clean prefix, completion, or H3/object authority.
/// The adapter and decoded original (including RV) stay borrowed until its
/// immediate consumer verifies the actual stage-cursor row and consumes it.
pub(crate) struct S1OriginalDisposition<'adapter, 'input> {
    original: &'input crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    adapter: &'adapter mut JournalAdapter,
    kind: S1OriginalKind,
}

enum S1OriginalKind {
    RetainedH8,
    ReleasedTainted,
}

impl S1OriginalDisposition<'_, '_> {
    /// Consume the disposition for its exact immutable input,
    /// reporting whether a real mark committed: `true` only on the
    /// strict retained path, which retains the S1 subject; a
    /// released-tainted disposition consumes without marking and
    /// reports `false`, so marks counters fed by this report count
    /// only real marks.
    pub(crate) fn consume_for(
        self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Result<bool, RawQuantumRefusal> {
        if !std::ptr::eq(self.original, input) {
            return Err(RawQuantumRefusal::Admission);
        }
        match self.kind {
            S1OriginalKind::RetainedH8 => self
                .adapter
                .retain_s1only_subject(self.original)
                .map(|()| true),
            S1OriginalKind::ReleasedTainted => Ok(false),
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))] // Prepared-claim/audit ports; the ordinary Joint lane remains inactive.
impl IngestedRaw {
    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }

    pub(crate) fn matches_admission(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> bool {
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && admitted.collected_origin().is_some_and(|origin| {
                origin.quantum == self.raw.identity && origin.position == admitted.h0_ordinal()
            })
    }

    pub(crate) fn matches_retained_admission(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> bool {
        // The current proof supplies only the already-validated owner/frontier.
        // The older allocation must still own this exact physical H8 entry.
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && adapter.matches_retained_admission(admitted)
    }

    /// Whether a void recorded wiping this admission's retained original
    /// before the claim: a same-domain collected admission whose exact H8
    /// invocation left `open` under the latest void wipe. The claim step
    /// sheds such admissions as plain S1 (never staging an orphan
    /// head a later seal could trip over).
    pub(crate) fn admission_voided(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> bool {
        admitted.journal_binding().0 == self.raw.producers.native_domain()
            && adapter.admission_voided(admitted)
    }

    /// Dispose this admission's still-retained, unclaimed H8 original
    /// when the claim step classified it as `Unclaimable`. Only an
    /// admission this ingest can name (same native domain, collected
    /// from this quantum or an older one) reaches the adapter's exact
    /// checks; a stale caller-supplied ingest leaves a future quantum's
    /// original alone.
    pub(crate) fn dispose_unclaimable_original(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &mut JournalAdapter,
    ) -> bool {
        if admitted.journal_binding().0 != self.raw.producers.native_domain() {
            return false;
        }
        let Some(origin) = admitted.collected_origin() else {
            return false;
        };
        if origin.newer_than(self.raw.identity) {
            return false;
        }
        adapter.dispose_unclaimable_original(admitted)
    }

    /// Classify an admission whose exact claim failed, so the claim step
    /// can retain it as plain S1 instead of stopping the lane. An
    /// admission from another native domain, an admission with no
    /// collected origin, or an admission collected in a newer quantum
    /// than this ingest (a caller-supplied stale ingest) cannot name a
    /// consistent original here, so each degrades under the
    /// cause-neutral `Unclaimable` cause. Otherwise the adapter names
    /// only what it can observe exactly.
    pub(crate) fn claim_refusal_cause(
        &self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        adapter: &JournalAdapter,
    ) -> crate::discovery::caller_registry::instance_input::PlainS1Cause {
        use crate::discovery::caller_registry::instance_input::PlainS1Cause;
        if admitted.journal_binding().0 != self.raw.producers.native_domain() {
            return PlainS1Cause::Unclaimable;
        }
        let Some(origin) = admitted.collected_origin() else {
            return PlainS1Cause::Unclaimable;
        };
        if origin.newer_than(self.raw.identity) {
            return PlainS1Cause::Unclaimable;
        }
        adapter.claim_refusal_cause(admitted)
    }

    pub(crate) fn disposition_s1only_original<'adapter, 'input>(
        &self,
        adapter: &'adapter mut JournalAdapter,
        producers: &SessionDrainProducers,
        admitted: &'input crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Result<S1OriginalDisposition<'adapter, 'input>, RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        let current_original = self.matches_admission(admitted);
        if !current_original && !self.matches_retained_admission(admitted, adapter) {
            return Err(RawQuantumRefusal::Admission);
        }
        // Always try the unchanged strict physical-H8 path FIRST. The
        // alternate predicate rejects ANY matching custody/claim/refusal,
        // so a failed retained-path check can never become a released proof.
        let kind = match adapter.preflight_s1only_subject(admitted) {
            Ok(_) => S1OriginalKind::RetainedH8,
            Err(reason) => {
                if !current_original || !adapter.released_tainted_s1_original(admitted, producers) {
                    return Err(reason);
                }
                S1OriginalKind::ReleasedTainted
            }
        };
        Ok(S1OriginalDisposition {
            original: admitted,
            adapter,
            kind,
        })
    }

    pub(crate) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.raw.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier() != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    // Only the existing journal-owned single-seal consumer can extract this
    // actual collection. Multi-domain audit ownership replaces that consumer
    // before ordinary activation; outside callers receive only this proof.
    #[cfg(test)]
    pub(super) fn into_collection(self) -> JournalCollection {
        self.raw.collection
    }

    pub(super) fn into_provenance(self) -> (RawProvenance, ConsumptionOrdinal) {
        (self.raw, self.frontier)
    }

    #[cfg(test)]
    pub(crate) fn into_collection_for_birth_test(self) -> JournalCollection {
        self.into_collection()
    }
}

/// The gap an ingest-break void names
/// ([`JointCaptureOwner::void_ingest_break`]); the caller records it as
/// the void's own gap, since the void's failure rides the next audit
/// frame's raw slot instead of a seal.
pub(crate) const INGEST_BREAK_VOID_GAP: JournalGap = JournalGap::IngestBreakLoss;

/// Ruling O6-2b: the typed gap reason for one image's pre-key
/// disposal loss, with its exact open-call count (`None` for any other
/// disposal gap, which this disclosure never names).
pub(crate) fn pregrant_loss_gap_reason(gap: JournalGap, calls: u64) -> Option<String> {
    matches!(
        gap,
        JournalGap::PregrantNonAdmission | JournalGap::PregrantRawLoss
    )
    .then(|| format!("joint_{}_history_loss calls={calls}", gap.label()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawDisposeReason {
    Empty,
    NoAdmission,
    Capacity,
    TerminalLoss,
}

/// Original negative custody/effects. There is no collection/audit/bootstrap
/// extraction port: an empty disposition grants no clean object prefix.
pub(crate) struct RawDisposition {
    raw: RawProvenance,
    frontier: ConsumptionOrdinal,
    reason: RawDisposeReason,
    failure: Option<SealFailure>,
    /// Ruling O6-2b: per image (image order), the exact count of calls
    /// still open in a pre-key disposal, disposed as named loss.
    pregrant_losses: Vec<u64>,
    prepaid_bytes: usize,
    // Original effect/scope buffers drop before their retained reservation.
    _storage: ResourceLease,
}

#[cfg_attr(not(test), allow(dead_code))] // The staged machine will retain/deliver this negative before activation.
impl RawDisposition {
    pub(crate) fn reason(&self) -> RawDisposeReason {
        self.reason
    }

    /// Per image, the exact count of open calls this pre-key disposal
    /// released as named loss (empty otherwise).
    pub(crate) fn pregrant_losses(&self) -> &[u64] {
        &self.pregrant_losses
    }

    pub(crate) fn failure(&self) -> Option<&SealFailure> {
        self.failure.as_ref()
    }

    pub(super) fn prepaid_bytes(&self) -> usize {
        self.prepaid_bytes
    }

    pub(crate) fn identity(&self) -> RawQuantumIdentity {
        self.raw.identity
    }

    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }

    pub(crate) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.raw.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier() != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        RawProvenance,
        ConsumptionOrdinal,
        RawDisposeReason,
        Option<SealFailure>,
        ResourceLease,
    ) {
        (
            self.raw,
            self.frontier,
            self.reason,
            self.failure,
            self._storage,
        )
    }
}

pub(crate) struct RawJointQuantum {
    identity: RawQuantumIdentity,
    ordered: Vec<JournalIngestItem>,
    ordinary: Vec<DecodedEventRecord>,
    audit: JournalCollection,
    native: NativeDomainId,
    producers: SessionDrainProducers,
    descriptors: [ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    capacity: usize,
    attempted: usize,
    malformed_seen: u64,
    discarded_seen: u64,
    h0_origins: Vec<H0Origin>,
    h0_delivered: usize,
    completed_delivered: bool,
    h0_pending: bool,
    h0_reported: bool,
    // Inline provenance is included in storage_bytes' size_of::<Self>().
    h0_owner: Option<crate::semantic_capture::CollectedH0Owner>,
    finish: Option<CollectedFinishAssociation>,
    invocations: Vec<RawInvocation>,
    ledger_generation: Option<LedgerGeneration>,
    resource_refused: bool,
    cuts: Option<RawCuts>,
    _charge: ResourceLease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawQuantumRefusal {
    Capacity,
    H0Active,
    ForeignDescriptors,
    ForeignDrain,
    ForeignCapture,
    ForeignLedger,
    DrainUnbound,
    H0Undelivered,
    IdentityExhausted,
    InvalidLimit,
    Resource(SemanticResourceRefusal),
    Ledger(super::LedgerRefusal),
    Allocation,
    Admission,
    StaleFrontier,
    DispositionMismatch,
    H3Undisposed,
    ClosureStale,
    Stopped,
    Cut(super::BirthCutRefusal),
    Cursor(crate::events::EventsCutRefusal),
    Fault(FaultReadError),
}

impl RawQuantumRefusal {
    /// Stable variant name for diagnosis (the Staging line).
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Capacity => "Capacity",
            Self::H0Active => "H0Active",
            Self::ForeignDescriptors => "ForeignDescriptors",
            Self::ForeignDrain => "ForeignDrain",
            Self::ForeignCapture => "ForeignCapture",
            Self::ForeignLedger => "ForeignLedger",
            Self::DrainUnbound => "DrainUnbound",
            Self::H0Undelivered => "H0Undelivered",
            Self::IdentityExhausted => "IdentityExhausted",
            Self::InvalidLimit => "InvalidLimit",
            Self::Resource(_) => "Resource",
            Self::Ledger(_) => "Ledger",
            Self::Allocation => "Allocation",
            Self::Admission => "Admission",
            Self::StaleFrontier => "StaleFrontier",
            Self::DispositionMismatch => "DispositionMismatch",
            Self::H3Undisposed => "H3Undisposed",
            Self::ClosureStale => "ClosureStale",
            Self::Stopped => "Stopped",
            Self::Cut(_) => "Cut",
            Self::Cursor(_) => "Cursor",
            Self::Fault(_) => "Fault",
        }
    }

    /// Whether this refusal names load pressure rather than a broken
    /// invariant: the overload allowlist the terminal cause reads. Only
    /// resource exhaustion and the transient staging-contention family
    /// (shutdown/preflight races, pending-return timing) type as
    /// overload; every ownership, cursor, sequencing and proof refusal
    /// stays internal (rc=1) even with observed calls. Exhaustive by
    /// construction: a new variant must pick a side here.
    pub(crate) fn is_overload_shaped(&self) -> bool {
        match self {
            // Resource exhaustion under load: pressure, not breakage.
            Self::Capacity | Self::Allocation | Self::Resource(_) => true,
            Self::Ledger(super::LedgerRefusal::Full) => true,
            // Transient staging contention: the stopped-adapter
            // shutdown race (the tip-loaded witness), preflight races
            // under concurrent quanta, and unreleasable-pending-return
            // lifecycle timing. The re-arm recovers each with counted
            // gaps. The pure-invariant Admission sites (same-input
            // pointer mismatch) are unconstructible through the stage
            // path, so they cannot reach this classifier from staging.
            Self::Admission => true,
            // Ownership: the batch/quantum/producers disagree about
            // whose data this is. Never pressure.
            Self::ForeignDescriptors
            | Self::ForeignDrain
            | Self::ForeignCapture
            | Self::ForeignLedger
            | Self::Ledger(super::LedgerRefusal::ReplayRefused)
            | Self::DrainUnbound => false,
            // State-machine and sequencing invariants: H0 still
            // active or undelivered, exhausted identity, bad limit,
            // stale frontier, disposition/cut/cursor mismatch,
            // undisposed H3, stale closure, stopped sequencing, fault
            // reads. Each means an expectation broke, not that load
            // spiked.
            Self::H0Active
            | Self::H0Undelivered
            | Self::IdentityExhausted
            | Self::InvalidLimit
            | Self::StaleFrontier
            | Self::DispositionMismatch
            | Self::H3Undisposed
            | Self::ClosureStale
            | Self::Stopped
            | Self::Cut(_)
            | Self::Cursor(_)
            | Self::Fault(_) => false,
        }
    }

    /// Whether this refusal means the batch is not this lane's
    /// (the `validate_owner` set): a foreign capture, a foreign
    /// ledger, or a frontier this lane already consumed past.
    /// The D2 wrapper re-raises these untouched (retain); every
    /// other refusal terminalizes there as a counted loss row.
    /// Exhaustive by construction: a new variant fails to compile
    /// until it picks a side here.
    pub(crate) fn is_owner_refusal(&self) -> bool {
        match self {
            // Not this lane's batch: retain untouched.
            Self::ForeignCapture | Self::ForeignLedger | Self::StaleFrontier => true,
            // Ownership-adjacent but lane-local: foreign
            // descriptors/drains, replayed ledgers and unbound
            // drains name a broken binding, not another lane's
            // batch — terminalize.
            Self::ForeignDescriptors
            | Self::ForeignDrain
            | Self::Ledger(super::LedgerRefusal::ReplayRefused)
            | Self::DrainUnbound => false,
            // Pressure, capacity and state-machine refusals are
            // all lane-local failures — terminalize.
            Self::Capacity
            | Self::Allocation
            | Self::Resource(_)
            | Self::Ledger(super::LedgerRefusal::Full)
            | Self::Admission
            | Self::H0Active
            | Self::H0Undelivered
            | Self::IdentityExhausted
            | Self::InvalidLimit
            | Self::DispositionMismatch
            | Self::H3Undisposed
            | Self::ClosureStale
            | Self::Stopped
            | Self::Cut(_)
            | Self::Cursor(_)
            | Self::Fault(_) => false,
        }
    }
}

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

impl RawJointQuantum {
    pub(crate) fn birth_cut(&self) -> Option<&super::JournalBirthCut> {
        self.cuts.as_ref().map(|cuts| &cuts.birth)
    }

    /// The production cursor-bound collector. `stop` is the genuine terminal
    /// producer position when present; ordinary service leaves it absent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_bounded_with_adapter<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        stop: Option<usize>,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<Self, RawQuantumRefusal> {
        Self::begin_bounded_with_adapter(
            drain,
            descriptors,
            limit,
            limit.min(1_024),
            stop,
            fault,
            producers,
            reserve,
            adapter,
        )
        .map(|(raw, _)| raw)
    }

    /// Allocate the complete original independently from its first work slice.
    /// None means no cursor poll occurred, never an observed-empty proof.
    #[allow(clippy::too_many_arguments)] // Same owner/cursor inputs plus independent capacity and work.
    pub(crate) fn begin_bounded_with_adapter<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        capacity: usize,
        initial_work: usize,
        stop: Option<usize>,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<(Self, Option<crate::events::DispatchPoll>), RawQuantumRefusal> {
        if initial_work > 1_024 {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        let start = drain.consumption_cut().map_err(RawQuantumRefusal::Cursor)?;
        if !producers.matches_events(start.events()) || !adapter.bind_resource_producers(producers)
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        let birth = adapter
            .resolve_birth_cut(&start, producers)
            .map_err(RawQuantumRefusal::Cut)?;
        adapter
            .ledger
            .prepare_capacity()
            .map_err(RawQuantumRefusal::Ledger)?;
        let mut raw = Self::collect_inner(
            drain,
            descriptors,
            capacity,
            fault,
            producers,
            reserve,
            Some((
                &mut adapter.ledger,
                &adapter.open,
                producers,
                &adapter.tainted_images,
                &adapter.derived_absent,
            )),
            0,
        )?;
        // Read no more records than the shared ledger can reserve for. At
        // least one record keeps a requested first poll real; a full ledger
        // then refuses that START exactly as before, with its loss disclosed.
        let initial_work = match raw.shared_intake_room(&adapter.ledger) {
            Some(room) => initial_work.min(room.max(1)),
            None => initial_work,
        };
        let poll = (initial_work != 0).then(|| {
            raw.poll_slice_using(
                drain,
                descriptors,
                initial_work.min(capacity),
                fault,
                Some((
                    &mut adapter.ledger,
                    &adapter.open,
                    producers,
                    &adapter.tainted_images,
                    &adapter.derived_absent,
                )),
                |drain, rows, work, ordinary, journal| {
                    Self::read_bounded_slice(drain, rows, work, stop, ordinary, journal)
                },
            )
        });
        raw.cuts = Some(RawCuts {
            start,
            end: poll.and_then(|_| drain.consumption_cut().ok()),
            poll,
            birth,
        });
        Ok((raw, poll))
    }

    fn read_bounded_slice<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        rows: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        stop: Option<usize>,
        ordinary: &mut dyn FnMut(DecodedEventRecord) -> ControlFlow<()>,
        journal: &mut dyn FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> anyhow::Result<crate::events::DispatchPoll> {
        let Some(stop) = stop else {
            return Ok(drain.poll_dispatched_quantum(Some(work), rows, ordinary, journal));
        };
        let delivered = Cell::new(0usize);
        let malformed = drain.malformed();
        let (post_stop, backlog) = crate::events::poll_dispatched_records_to_position(
            drain,
            stop,
            Some(work),
            rows,
            |record| {
                delivered.set(delivered.get() + 1);
                ordinary(record)
            },
            |record| {
                delivered.set(delivered.get() + 1);
                journal(record)
            },
        )?;
        anyhow::ensure!(!post_stop, "records beyond original terminal cut");
        Ok(crate::events::DispatchPoll {
            attempted: delivered.get() + drain.malformed().saturating_sub(malformed) as usize,
            backlog,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn continue_bounded_with_adapter<S: BoundedRecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        stop: Option<usize>,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        adapter: &mut JournalAdapter,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        let current = drain.consumption_cut().map_err(RawQuantumRefusal::Cursor)?;
        if !self
            .cuts
            .as_ref()
            .and_then(|cuts| match cuts.poll {
                None => Some(&cuts.start),
                Some(_) => cuts.end.as_ref(),
            })
            .is_some_and(|end| end.same_boundary(&current))
            || !producers.matches_events(current.events())
            || !self.matches_producers(producers)
            || !adapter.bind_resource_producers(producers)
        {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if self.ledger_generation.is_none() || self.ledger_generation != adapter.ledger.generation()
        {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        if descriptors != &self.descriptors {
            return Err(RawQuantumRefusal::ForeignDescriptors);
        }
        if !(1..=1_024).contains(&work) {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        if self.h0_pending || self.completed_delivered {
            return Err(RawQuantumRefusal::H0Active);
        }
        if self.attempted == self.capacity {
            return Err(RawQuantumRefusal::Capacity);
        }
        self.observe_counters(drain.malformed(), drain.discarded());
        self.observe_fault(fault.fault_epoch())
            .map_err(RawQuantumRefusal::Fault)?;
        // The same shared-ledger bound as the first slice; the machine
        // closes a quantum whose room is spent rather than asking for more.
        let room = self
            .shared_intake_room(&adapter.ledger)
            .map_or(usize::MAX, |room| room.max(1));
        let poll = self.poll_slice_using(
            drain,
            descriptors,
            work.min(self.capacity - self.attempted).min(room),
            fault,
            Some((
                &mut adapter.ledger,
                &adapter.open,
                producers,
                &adapter.tainted_images,
                &adapter.derived_absent,
            )),
            |drain, rows, work, ordinary, journal| {
                Self::read_bounded_slice(drain, rows, work, stop, ordinary, journal)
            },
        );
        let cuts = self.cuts.as_mut().expect("checked original cuts");
        cuts.end = drain.consumption_cut().ok();
        cuts.poll = Some(poll);
        Ok(poll)
    }

    fn storage_bytes(limit: usize) -> usize {
        // All four arrays coexist. reserve_exact requests capacity once;
        // callbacks never grow them. Include each allocation's padding.
        limit
            * (size_of::<JournalIngestItem>()
                + size_of::<DecodedEventRecord>()
                + size_of::<H0Origin>())
            + limit.min(super::MAX_UNSETTLED_STAGED) * size_of::<RawInvocation>()
            + 4 * OWNED_ALLOCATION_PADDING
            + size_of::<Self>()
    }

    pub(crate) fn matches_producers(&self, producers: &SessionDrainProducers) -> bool {
        self.producers.same_producers(producers)
    }

    pub(crate) fn pending_h0_records(&self) -> usize {
        self.ordinary.len()
    }

    /// Demand-admission trigger: the distinct (pid, image, provider
    /// slot) of the quantum's pending call records with each source's
    /// first-call instant and exact record count, in first-seen order.
    /// Records without an image ticket prove no caller and are
    /// skipped, as are non-call records: FORK records ride `ordinary`
    /// with slot 0 (the field is unset) and a ticketed child image,
    /// so without the call filter every fork on the machine would
    /// intake as a demand source for slot 0 and starve real callers
    /// behind it. Read-only: it grants no admission or custody.
    pub(crate) fn pending_call_sources(&self) -> Vec<PendingCallSource> {
        let mut seen: BTreeMap<(u32, u64, u64, u32), usize> = BTreeMap::new();
        let mut out = Vec::new();
        for record in &self.ordinary {
            let event = &record.base.event;
            if event.event_type != p11scope_ebpf_common::event_type::CALL {
                continue;
            }
            if event.image.task_cookie == 0 {
                continue;
            }
            let pid = (event.pid_tgid >> 32) as u32;
            let key = (
                pid,
                event.image.task_cookie,
                event.image.exec_id,
                event.slot,
            );
            if let Some(&at) = seen.get(&key) {
                let kept: &mut PendingCallSource = &mut out[at];
                kept.first_call_ns = kept.first_call_ns.min(event.ts_ns);
                kept.calls = kept.calls.saturating_add(1);
                continue;
            }
            seen.insert(key, out.len());
            out.push(PendingCallSource {
                pid,
                image: event.image,
                slot: event.slot,
                first_call_ns: event.ts_ns,
                calls: 1,
            });
        }
        out
    }

    /// Test-only scripted quantum: owned ordinary records over
    /// stand-in producers, for suites that read the pending records
    /// without validating or ingesting (demand admission reads
    /// `ordinary` only). Never ingests or releases against a live
    /// ledger; never passes a preflight.
    #[cfg(test)]
    pub(crate) fn scripted_for_test(ordinary: Vec<DecodedEventRecord>) -> Self {
        let domain = NativeDomainId::mint();
        let events = crate::events::EventsDomain::test_standin(0x6e1);
        let producers = crate::attach::SessionDrainProducers::test_pair(domain, events);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let charge = pool
            .reserver()
            .reserve(std::mem::size_of::<RawJointQuantum>())
            .expect("a test quantum reserves");
        let capacity = ordinary.len();
        Self {
            identity: RawQuantumIdentity::for_test(0x6e1),
            ordered: Vec::new(),
            ordinary,
            audit: crate::semantics_objects::journal::audit::JournalCollection {
                ingested: 0,
                ordinary: 0,
                malformed_delta: 0,
                discarded_delta: 0,
                counter_error: false,
                resource_refused: false,
                fault_before: 0,
                fault_after: 0,
                fault_error: None,
                drain_domain: 0,
                h0_allocated_below: 0,
            },
            native: domain,
            producers,
            descriptors: [ObjectDescriptorWire::default(); MAX_DESCRIPTORS as usize],
            capacity,
            attempted: 0,
            malformed_seen: 0,
            discarded_seen: 0,
            h0_origins: Vec::new(),
            h0_delivered: 0,
            completed_delivered: false,
            h0_pending: false,
            h0_reported: false,
            h0_owner: None,
            finish: None,
            invocations: Vec::new(),
            ledger_generation: None,
            resource_refused: false,
            cuts: None,
            _charge: charge,
        }
    }

    /// Scheduling only: whether this quantum holds a journaled START
    /// whose END may still arrive. A BEGIN counts as open when this
    /// quantum owns its raw reservation, it is neither terminal nor
    /// poisoned, it promises an END, and its function is modeled and
    /// affecting. Read-only: it grants no admission or custody.
    pub(crate) fn has_open_affecting_start(&self) -> bool {
        self.invocations.iter().any(|entry| {
            entry.owns_raw
                && !entry.terminal
                && !entry.poisoned
                && !entry.begin.no_end()
                && entry
                    .begin
                    .descriptor()
                    .checked_sub(1)
                    .is_some_and(|function| {
                        endpoint_class(function) == Some(EndpointClass::ModeledAffecting)
                    })
        })
    }

    /// Scheduling only: whether every pending H0 record is a
    /// `COUNT_ONLY` setup call under the lane's plan — a call H0 will
    /// count but never admit. Empty is false, and an unresolvable
    /// slot is false: when unsure, the quantum closes. Read-only.
    pub(crate) fn h0_records_all_count_only(&self, plan: &AttachPlan) -> bool {
        if self.ordinary.is_empty() {
            return false;
        }
        self.ordinary.iter().all(|record| {
            plan.slots
                .iter()
                .find(|slot| slot.index == record.base.event.slot)
                .is_some_and(|slot| plan.effective_semantics(slot) == SlotSemantics::COUNT_ONLY)
        })
    }

    /// Scheduling only: whether the BEGIN-tracking table can take no
    /// more invocations, or collection already refused a record.
    /// Read-only.
    pub(crate) fn begin_table_full_or_refused(&self) -> bool {
        self.resource_refused || self.invocations.len() >= self.invocations.capacity()
    }

    /// Scheduling only: how many more wire records this quantum may read
    /// while reservations held outside it (key associations, STARTs
    /// carried from earlier quanta) share the ledger's fixed table. A
    /// record mints at most one reservation, so reading no more than the
    /// room never refuses a START for want of one. None when nothing
    /// outside holds a slot: the quantum keeps its own BEGIN-table bound.
    pub(crate) fn shared_intake_room(&self, ledger: &StagingLedger) -> Option<usize> {
        let owned = self
            .invocations
            .iter()
            .filter(|entry| entry.owns_raw)
            .count();
        (ledger.census() > owned).then(|| ledger.reservation_room())
    }

    #[cfg(test)]
    pub(crate) fn resource_refused_for_test(&self) -> bool {
        self.resource_refused
    }

    #[cfg(test)]
    pub(crate) fn invocations_for_test(&self) -> usize {
        self.invocations.len()
    }

    fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        if !self.matches_producers(producers)
            || !adapter
                .resource_producers
                .as_ref()
                .is_some_and(|retained| retained.same_producers(producers))
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if self.ledger_generation.is_none() || self.ledger_generation != adapter.ledger.generation()
        {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        Ok(())
    }

    pub(super) fn ready_for_ingest(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        if adapter.stopped || adapter.invalidated {
            return Err(RawQuantumRefusal::Stopped);
        }
        if !self.h0_reported
            || !self.ordinary.is_empty()
            || self.h0_pending
            || self.cuts.as_ref().is_some_and(|cuts| cuts.poll.is_none())
        {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        Ok(())
    }

    /// The original collection may refresh its first provider before H0 has
    /// routed ordinary records. This checks custody, never delivery or health.
    pub(crate) fn validate_refresh(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        if adapter.stopped || adapter.invalidated {
            return Err(RawQuantumRefusal::Stopped);
        }
        let cuts = self
            .cuts
            .as_ref()
            .ok_or(RawQuantumRefusal::DispositionMismatch)?;
        if !producers.matches_events(cuts.start.events())
            || !cuts.end.as_ref().is_some_and(|end| {
                producers.matches_events(end.events()) && end.cursor() == cuts.start.cursor()
            })
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if !adapter.accepts_birth_cut(&cuts.birth)
            || adapter.consumed_frontier() != cuts.birth.ordinal
            || !adapter
                .stream_boundary
                .as_ref()
                .is_some_and(|boundary| boundary.same_boundary(&cuts.start))
        {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    /// Read-only preparation gate over this original collector allocation.
    /// A malformed/loss collection can still carry its genuine negative;
    /// matching custody never upgrades its cuts to a clean prefix.
    pub(crate) fn validate_preparation(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.ready_for_ingest(adapter, producers)?;
        let cuts = self
            .cuts
            .as_ref()
            .ok_or(RawQuantumRefusal::DispositionMismatch)?;
        if !producers.matches_events(cuts.start.events())
            || !cuts
                .end
                .as_ref()
                .is_some_and(|end| producers.matches_events(end.events()))
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if adapter.consumed_frontier() != cuts.birth.ordinal {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    /// Original custody for local pending resolution, not completed-Q drain
    /// or admission authority. A bounded original may legitimately end before
    /// Q, and malformed/lost input remains eligible for truthful negatives.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn validate_pending_finish(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_pending_finish_report(adapter, producers, discovery, q)?;
        if !self.h0_pending {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        Ok(())
    }

    /// Custody recheck for a report already produced by the actual Capture.
    /// A resolved report may have cleared h0_pending; this does not authorize
    /// another expiry or an ingestion/positive seal by itself.
    pub(crate) fn validate_pending_finish_report(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_collected_report_owner(adapter, producers)?;
        self.validate_collected_q(producers, discovery, q)
    }

    /// Producer/cursor containment only. The actual phase still checks its
    /// refresh/H0/frontier obligations before any native or report mutation.
    pub(crate) fn validate_collected_q(
        &self,
        producers: &SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), RawQuantumRefusal> {
        let cuts = self
            .cuts
            .as_ref()
            .ok_or(RawQuantumRefusal::DispositionMismatch)?;
        let end = cuts.end.as_ref().ok_or(RawQuantumRefusal::H0Undelivered)?;
        if !self.matches_producers(producers)
            || !q.matches_owner(producers, discovery)
            || !q.covers_events_bounds(&cuts.start)
            || !q.covers_events_bounds(end)
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        Ok(())
    }

    /// Global Stop is permitted only for the same final empty original at Q;
    /// earlier capacity-full/pending originals must finish by their own route.
    pub(crate) fn validate_final_stop(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_pending_finish_report(adapter, producers, discovery, q)?;
        let end = self
            .cuts
            .as_ref()
            .and_then(|cuts| cuts.end.as_ref())
            .ok_or(RawQuantumRefusal::H0Undelivered)?;
        if self.attempted != 0
            || !self.ordered.is_empty()
            || !self.h0_origins.is_empty()
            || self.h0_pending
            || self.finish.is_some()
            || !q.events_at_bound(end)
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        Ok(())
    }

    pub(crate) fn note_h0_finish(
        &mut self,
        report: crate::semantic_capture::CollectedH0FinishDisposition,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        let (disposition, position) = report.into_parts();
        let ledger = self
            .ledger_binding()
            .ok_or(RawQuantumRefusal::ForeignLedger)?;
        self.note_h0_report(disposition)?;
        let capture = self.h0_owner.ok_or(RawQuantumRefusal::ForeignCapture)?;
        self.finish = Some(CollectedFinishAssociation {
            identity: self.identity,
            frontier: adapter.consumed_frontier(),
            ledger,
            producers: producers.clone(),
            capture,
            position,
        });
        Ok(())
    }

    pub(crate) fn matches_final_stop_report(
        &self,
        report: &crate::semantic_capture::TickReport,
    ) -> bool {
        let Some(finish) = &self.finish else {
            return false;
        };
        self.audit.h0_allocated_below == report.allocated_below()
            && !self.h0_pending
            && report.current().is_empty()
            && report.outcomes().len() == 1
            && matches!(&report.outcomes()[0], crate::semantic_capture::TickOutcome::Invalidation(v)
                if matches!(v.scope(), crate::semantic_capture::InvalidationScope::Stopped)
                    && v.position() == Some(finish.position))
    }

    pub(crate) fn take_finish_association(&mut self) -> Option<CollectedFinishAssociation> {
        self.finish.take()
    }

    /// Recheck the unchanged original at report transfer, including when
    /// ordinary bounded service resumes it. This grants neither Q nor expiry.
    pub(crate) fn validate_collected_report_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier()
            != self
                .cuts
                .as_ref()
                .ok_or(RawQuantumRefusal::DispositionMismatch)?
                .birth
                .ordinal
        {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        if adapter.stopped || adapter.invalidated {
            return Err(RawQuantumRefusal::Stopped);
        }
        if !self.h0_reported || !self.ordinary.is_empty() {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        let cuts = self
            .cuts
            .as_ref()
            .ok_or(RawQuantumRefusal::DispositionMismatch)?;
        let end = cuts.end.as_ref().ok_or(RawQuantumRefusal::H0Undelivered)?;
        if cuts.poll.is_none()
            || !producers.matches_events(cuts.start.events())
            || !producers.matches_events(end.events())
            || cuts.start.cursor() != end.cursor()
        {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        Ok(())
    }

    /// The actual allocated H0 slot and decoded wire/resource origin must
    /// agree. This only permits negative resolution of that pending original.
    pub(crate) fn matches_pending_h0_original(
        &self,
        position: u64,
        origin: CollectedCallOrigin,
        record: &DecodedEventRecord,
        adapter: &JournalAdapter,
    ) -> bool {
        if !origin.in_quantum(self.identity) || origin.position != position {
            return false;
        }
        let Ok(at) = self
            .h0_origins
            .binary_search_by_key(&origin.wire_index, |item| item.wire_index)
        else {
            return false;
        };
        if self.h0_origins[at].allocation != Some(origin) {
            return false;
        }
        let Some(item) = self.ordered.get(origin.wire_index) else {
            return false;
        };
        let decoded = match item {
            JournalIngestItem::Ordinary(original) => *original,
            JournalIngestItem::Journal(JournalRecord::End(end)) => {
                let Some(original) =
                    crate::events::project_journal_end_payload(end, &self.descriptors)
                else {
                    return false;
                };
                let key = (end.thread(), end.sequence());
                let entry = self
                    .invocations
                    .iter()
                    .find(|entry| (entry.begin.thread(), entry.begin.sequence()) == key);
                let expected = entry.filter(|entry| {
                    entry.terminal
                        && !entry.poisoned
                        && !entry.begin.no_end()
                        && end_agrees_with_begin(&entry.begin, end)
                        && adapter.ledger.matches_reservation(&entry.reservation)
                });
                match (expected, record.joint_resource) {
                    (Some(entry), Some(resource))
                        if resource.matches_producers(&self.producers)
                            && resource.invocation == key
                            && resource.reservation.same_reservation(&entry.reservation) => {}
                    (None, None) if self.resource_refused => {}
                    _ => return false,
                }
                original
            }
            _ => return false,
        };
        if matches!(item, JournalIngestItem::Ordinary(_)) && record.joint_resource.is_some() {
            return false;
        }
        decoded.same_decoded_payload(record)
    }

    /// Report association only: an I/O callback's Ok(()) cannot substitute
    /// for the private Capture stamp/ack and exact original negative slots.
    pub(crate) fn matches_pending_finish_report(
        &self,
        report: &crate::semantic_capture::TickReport,
    ) -> bool {
        if !self.h0_reported
            || !self.ordinary.is_empty()
            || report.allocated_below() == 0
            || report.allocated_below() != self.audit.h0_allocated_below
            || self.h0_pending != report.awaiting_floor().is_some()
            || !report.current().is_empty()
            || report.outcomes().is_empty()
        {
            return false;
        }
        let mut count = 0usize;
        for call in report.calls() {
            let Some(origin) = call.collected_origin() else {
                return false;
            };
            let Ok(at) = self
                .h0_origins
                .binary_search_by_key(&origin.wire_index, |item| item.wire_index)
            else {
                return false;
            };
            if !origin.in_quantum(self.identity)
                || call.token() != Some(origin.position)
                || self.h0_origins[at].allocation != Some(origin)
                || call.route()
                    != crate::discovery::instances::Route::Unknown(
                        crate::discovery::instances::UnknownReason::Unobserved,
                    )
            {
                return false;
            }
            count += 1;
        }
        count == report.outcomes().len()
    }

    /// Read-only routing hint for this actual empty original. Disposal and
    /// the later native/H3 audit still validate their own original custody;
    /// this cannot authorize a seal, release a claim or consume a terminal.
    pub(crate) fn can_dispose_empty(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<bool, RawQuantumRefusal> {
        self.validate_preparation(adapter, producers)?;
        Ok(self.ordered.is_empty()
            && self.attempted == 0
            && !self.collection_failed()
            && !self.resource_refused
            && adapter.disposed_has_only_future_input(adapter.consumed_frontier()))
    }

    #[cfg(test)]
    pub(crate) fn retained_capacities(&self) -> (usize, usize, usize) {
        (
            self.ordered.capacity(),
            self.ordinary.capacity(),
            self.h0_origins.capacity(),
        )
    }

    fn collection_failed(&self) -> bool {
        self.audit.malformed_delta != 0
            || self.audit.discarded_delta != 0
            || self.audit.counter_error
            || self.audit.fault_error.is_some()
            || self.audit.fault_before != self.audit.fault_after
    }

    /// A failed collection that no later quantum can recover from: the
    /// fault cell itself is unreadable or saturated, so fault eras are
    /// unprovable from here on, or a reader counter regressed,
    /// saturated, or could not be read, so the lost-history bound is
    /// unprovable. Every other failure is a bounded loss inside this
    /// quantum (exact malformed/discard deltas or an era move within
    /// the drain bracket — `discarded()` counts kernel-discarded
    /// reservations the reader consumed, an exact count, not an
    /// unscoped gap), which H0 fails scoped: this quantum's
    /// content sheds and later quanta audit normally, without advancing
    /// the shared fault era (JK-22: a bounded loss in one quantum must
    /// not invalidate every joint domain; BPF-side faults still raise).
    fn collection_failed_permanent(&self) -> bool {
        self.audit.fault_error.is_some() || self.audit.counter_error
    }

    fn contiguous_stream(&self, adapter: &JournalAdapter) -> bool {
        self.cuts.as_ref().is_some_and(|cuts| {
            adapter.accepts_birth_cut(&cuts.birth)
                && adapter.consumed_frontier() == cuts.birth.ordinal
                && adapter
                    .stream_boundary
                    .as_ref()
                    .is_some_and(|boundary| boundary.same_boundary(&cuts.start))
                && cuts
                    .end
                    .as_ref()
                    .is_some_and(|end| end.clean_successor_of(&cuts.start))
                && !self.collection_failed()
        })
    }

    /// One advancing borrow of the existing charged H0-origin table. No
    /// per-record search or second retained association is needed.
    fn classified_items(
        &self,
    ) -> impl Iterator<Item = (&JournalIngestItem, bool, Option<CollectedCallOrigin>)> {
        let mut origins = self.h0_origins.iter().peekable();
        self.ordered.iter().enumerate().map(move |(index, item)| {
            let (quiet, allocation) = if origins
                .peek()
                .is_some_and(|origin| origin.wire_index == index)
            {
                let origin = origins.next().expect("peeked original H0 position");
                (origin.quiet, origin.allocation)
            } else {
                (false, None)
            };
            (item, quiet, allocation)
        })
    }

    fn affecting_images(&self) -> impl Iterator<Item = (u64, u64)> {
        self.classified_items().flat_map(|(item, quiet, _)| {
            let images = match item {
                JournalIngestItem::Journal(JournalRecord::Begin(begin)) => {
                    [Some(JournalAdapter::image_of_begin(begin)), None]
                }
                JournalIngestItem::Journal(JournalRecord::End(end)) => {
                    [Some(super::end_image(end)), None]
                }
                JournalIngestItem::Journal(JournalRecord::Abandon(abandon)) => {
                    [Some((abandon.image_cookie(), abandon.image_exec())), None]
                }
                JournalIngestItem::Ordinary(record) => {
                    let event = &record.base.event;
                    let child = (event.child_image.task_cookie, event.child_image.exec_id);
                    [
                        (!quiet).then_some((event.image.task_cookie, event.image.exec_id)),
                        (child != (0, 0)).then_some(child),
                    ]
                }
            };
            images.into_iter().flatten()
        })
    }

    fn disposal_gap(&self, adapter: &JournalAdapter, unlocalized: bool) -> JournalGap {
        if adapter.stopped {
            return JournalGap::Stopped;
        }
        if adapter.invalidated {
            return JournalGap::AdapterInvalidated;
        }
        match self.audit.fault_error {
            Some(FaultReadError::Unreadable) => return JournalGap::FaultUnreadable,
            Some(FaultReadError::Saturated) => return JournalGap::FaultSaturated,
            None => {}
        }
        if self.audit.fault_before != self.audit.fault_after
            || adapter
                .last_fault
                .is_some_and(|last| last != self.audit.fault_before)
        {
            return JournalGap::FaultChanged;
        }
        if self.audit.counter_error {
            return JournalGap::CounterUnprovable;
        }
        if self.audit.malformed_delta != 0 {
            return JournalGap::Malformed;
        }
        if self.audit.discarded_delta != 0 {
            return JournalGap::Discarded;
        }
        if unlocalized {
            JournalGap::AdapterInvalidated
        } else {
            JournalGap::ImageTainted
        }
    }

    /// Borrow the retained H0 inputs. The collected leaf consumes copies into
    /// its existing router, then acknowledges them with its actual report.
    /// Keeping this Vec in place preserves the original preallocation even
    /// when a lifecycle-only slice precedes the eventual completed call.
    pub(crate) fn h0_input(
        &self,
        native: NativeDomainId,
        limit: usize,
    ) -> Result<(&[DecodedEventRecord], bool), RawQuantumRefusal> {
        if native != self.native {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if self.ordinary.len() > limit {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        Ok((&self.ordinary, self.collection_failed()))
    }

    /// This quantum's collection audit (malformed/discard deltas,
    /// counter/fault errors, fault bracket), for the stuck-transaction
    /// diagnostic only. Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn collection_audit_for_test(&self) -> JournalCollection {
        self.audit
    }

    pub(crate) fn h0_delivery(
        &mut self,
        native: NativeDomainId,
        limit: usize,
    ) -> Result<H0Delivery<'_>, RawQuantumRefusal> {
        self.h0_input(native, limit)?;
        let failed = self.collection_failed();
        let failed_permanent = failed && self.collection_failed_permanent();
        let birth_cut = self.birth_cut().cloned();
        Ok(H0Delivery {
            records: &self.ordinary,
            failed,
            failed_permanent,
            audit: CollectedQuantumAudit {
                fault_error: self.audit.fault_error,
                counter_error: self.audit.counter_error,
            },
            birth_cut,
            quantum: self.identity,
            positions: H0Positions {
                quantum: self.identity,
                origins: &mut self.h0_origins[self.h0_delivered..],
            },
        })
    }

    /// Associate only this actual H3 admission with its original ordinary
    /// wire item, before ingestion. This neither binds a key nor claims it.
    pub(crate) fn classify_ordinary(
        &mut self,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> Result<(), RawQuantumRefusal> {
        let origin = admitted
            .collected_origin()
            .ok_or(RawQuantumRefusal::Admission)?;
        let (domain, image, _, _) = admitted.journal_binding();
        if domain != self.native
            || origin.quantum != self.identity
            || admitted.h0_ordinal() != origin.position
        {
            return Err(RawQuantumRefusal::Admission);
        }
        let at = self
            .h0_origins
            .binary_search_by_key(&origin.wire_index, |item| item.wire_index)
            .map_err(|_| RawQuantumRefusal::Admission)?;
        let original = &mut self.h0_origins[at];
        if original.allocation != Some(origin) {
            return Err(RawQuantumRefusal::Admission);
        }
        if original.quiet {
            return Err(RawQuantumRefusal::Admission);
        }
        let Some(JournalIngestItem::Ordinary(record)) = self.ordered.get(origin.wire_index) else {
            return Err(RawQuantumRefusal::Admission);
        };
        let event = &record.base.event;
        let fingerprint = admitted
            .journal_call_fingerprint()
            .ok_or(RawQuantumRefusal::Admission)?;
        if image != event.image
            || !super::fingerprint_matches_event(&fingerprint, event)
            || admitted.journal_return_ns() != Some(event.ts_ns)
            || !matches!(
                super::endpoint_class(fingerprint.function),
                Some(super::EndpointClass::ProvedIrrelevant)
            )
        {
            return Err(RawQuantumRefusal::Admission);
        }
        original.quiet = true;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn take_h0_input(
        &mut self,
        native: NativeDomainId,
        limit: usize,
    ) -> Result<(Vec<DecodedEventRecord>, bool), RawQuantumRefusal> {
        let (_, failed) = self.h0_input(native, limit)?;
        Ok((std::mem::take(&mut self.ordinary), failed))
    }

    /// Only the actual collected-leaf capture stamps this opaque report. It
    /// has processed the borrowed inputs, so retain their wire mapping while
    /// clearing their delivery buffer without releasing its capacity.
    pub(crate) fn h0_identity(&self) -> RawQuantumIdentity {
        self.identity
    }

    /// Missing original ledger custody remains a refusal; no generation is
    /// reconstructed from scalar native/EVENTS words or another allocation.
    pub(crate) fn ledger_binding(&self) -> Option<CollectedLedgerBinding> {
        self.ledger_generation.map(CollectedLedgerBinding)
    }

    pub(crate) fn h0_waiting(&self) -> bool {
        self.h0_pending
    }

    #[cfg(test)]
    pub(crate) fn producers_for_test(&self) -> &SessionDrainProducers {
        &self.producers
    }

    pub(crate) fn note_h0_report(
        &mut self,
        report: crate::semantic_capture::CollectedH0Disposition,
    ) -> Result<(), RawQuantumRefusal> {
        let (owner, allocated_below, pending) = report
            .for_quantum(self.identity, self.native)
            .ok_or(RawQuantumRefusal::ForeignCapture)?;
        self.validate_h0_owner(owner)?;
        if allocated_below < self.audit.h0_allocated_below {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        self.h0_reported = true;
        self.h0_delivered += self.ordinary.len();
        self.completed_delivered |= self
            .ordinary
            .iter()
            .any(|record| record.base.event.event_type == p11scope_ebpf_common::event_type::CALL);
        self.ordinary.clear();
        self.audit.h0_allocated_below = allocated_below;
        self.h0_pending = pending;
        Ok(())
    }

    pub(crate) fn pin_h0_owner(
        &mut self,
        owner: crate::semantic_capture::CollectedH0Owner,
    ) -> Result<(), RawQuantumRefusal> {
        if self.h0_owner.is_some_and(|retained| retained != owner) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        self.h0_owner = Some(owner);
        Ok(())
    }

    pub(crate) fn validate_h0_owner(
        &self,
        owner: crate::semantic_capture::CollectedH0Owner,
    ) -> Result<(), RawQuantumRefusal> {
        if self.h0_owner != Some(owner) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        Ok(())
    }

    pub(crate) fn validate_h0_cut(
        &self,
        owner: crate::semantic_capture::CollectedH0Owner,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_h0_owner(owner)?;
        // A cut may resolve previously routed pending originals, but it may
        // not acknowledge ordinary records that no collected tick consumed.
        if !self.h0_reported || !self.ordinary.is_empty() {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        Ok(())
    }

    /// Same collected owner and a nonregressing actual Capture allocator,
    /// checked before a pending-resolution mutation or acknowledgement.
    pub(crate) fn validate_pending_h0_owner(
        &self,
        owner: crate::semantic_capture::CollectedH0Owner,
        allocated_below: u64,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_h0_cut(owner)?;
        if allocated_below < self.audit.h0_allocated_below {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    fn observe_fault(
        &mut self,
        reading: Result<u64, FaultReadError>,
    ) -> Result<(), FaultReadError> {
        let reading = reading.and_then(|epoch| {
            if epoch > u64::from(u32::MAX) {
                Err(FaultReadError::Saturated)
            } else {
                Ok(epoch)
            }
        });
        match reading {
            Ok(epoch) => {
                // Retain the first observed change even if a later read
                // returns to the original value. Never heal a broken chain.
                if self.audit.fault_after == self.audit.fault_before {
                    self.audit.fault_after = epoch;
                }
                Ok(())
            }
            Err(error) => {
                if self.audit.fault_error.is_none() || error == FaultReadError::Saturated {
                    self.audit.fault_error = Some(error);
                }
                Err(error)
            }
        }
    }

    fn observe_counters(&mut self, malformed: u64, discarded: u64) {
        fn advance(previous: &mut u64, total: &mut u64, current: u64) -> bool {
            let delta = current.checked_sub(*previous);
            let accumulated = delta.and_then(|delta| total.checked_add(delta));
            let failed = *previous == u64::MAX || current == u64::MAX || accumulated.is_none();
            if let Some(accumulated) = accumulated {
                *total = accumulated;
            }
            *previous = current;
            failed
        }
        self.audit.counter_error |= advance(
            &mut self.malformed_seen,
            &mut self.audit.malformed_delta,
            malformed,
        );
        self.audit.counter_error |= advance(
            &mut self.discarded_seen,
            &mut self.audit.discarded_delta,
            discarded,
        );
    }

    /// Continue the SAME allocation before completed-call H0 delivery. Work
    /// is bounded independently from total custody, including failed decode
    /// attempts. A full quantum refuses without asking the cursor for N+1.
    #[cfg(test)]
    pub(crate) fn continue_collect<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.continue_collect_inner(drain, descriptors, work, fault, producers, None)
    }

    pub(crate) fn continue_collect_with_adapter<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        adapter: &mut JournalAdapter,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        if self.ledger_generation.is_none() || self.ledger_generation != adapter.ledger.generation()
        {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        if !adapter.bind_resource_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        self.continue_collect_inner(
            drain,
            descriptors,
            work,
            fault,
            producers,
            Some((
                &mut adapter.ledger,
                &adapter.open,
                producers,
                &adapter.tainted_images,
                &adapter.derived_absent,
            )),
        )
    }

    #[allow(clippy::too_many_arguments)] // Existing cursor plus its one retained resource owner.
    fn continue_collect_inner<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        resources: Option<ResourceContext<'_>>,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        if !self.matches_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if drain.domain_id() != self.audit.drain_domain {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if descriptors != &self.descriptors {
            return Err(RawQuantumRefusal::ForeignDescriptors);
        }
        if !(1..=1_024).contains(&work) {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        if self.h0_pending || self.completed_delivered {
            return Err(RawQuantumRefusal::H0Active);
        }
        if self.attempted == self.capacity {
            return Err(RawQuantumRefusal::Capacity);
        }
        self.observe_counters(drain.malformed(), drain.discarded());
        self.observe_fault(fault.fault_epoch())
            .map_err(RawQuantumRefusal::Fault)?;
        Ok(self.poll_slice(
            drain,
            descriptors,
            work.min(self.capacity - self.attempted),
            fault,
            resources,
        ))
    }

    fn poll_slice<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        resources: Option<ResourceContext<'_>>,
    ) -> crate::events::DispatchPoll {
        self.poll_slice_using(
            drain,
            descriptors,
            work,
            fault,
            resources,
            |drain, rows, work, ordinary, journal| {
                Ok(drain.poll_dispatched_quantum(Some(work), rows, ordinary, journal))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_slice_using<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        mut resources: Option<ResourceContext<'_>>,
        read: impl FnOnce(
            &mut EventDrain<S>,
            &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
            usize,
            &mut dyn FnMut(DecodedEventRecord) -> ControlFlow<()>,
            &mut dyn FnMut(JournalRecord) -> ControlFlow<()>,
        ) -> anyhow::Result<crate::events::DispatchPoll>,
    ) -> crate::events::DispatchPoll {
        let ordered = RefCell::new(&mut self.ordered);
        let ordinary = RefCell::new(&mut self.ordinary);
        let h0_origins = RefCell::new(&mut self.h0_origins);
        let invocations = &mut self.invocations;
        let resource_refused = &mut self.resource_refused;
        let journal_count = Cell::new(0u64);
        let ordinary_wire_count = Cell::new(0u64);
        let mut deliver_ordinary = |record| {
            let index = ordered.borrow().len();
            h0_origins.borrow_mut().push(H0Origin {
                wire_index: index,
                allocation: None,
                quiet: false,
            });
            ordinary.borrow_mut().push(record);
            ordered
                .borrow_mut()
                .push(JournalIngestItem::Ordinary(record));
            ordinary_wire_count.set(ordinary_wire_count.get() + 1);
            ControlFlow::Continue(())
        };
        let mut deliver_journal = |record| {
            let index = ordered.borrow().len();
            let resource =
                resources
                    .as_mut()
                    .and_then(|(ledger, open, producers, tainted, absent)| {
                        Self::resource_for_record(
                            &record,
                            invocations,
                            ledger,
                            open,
                            producers,
                            tainted,
                            absent,
                            resource_refused,
                        )
                    });
            if let JournalRecord::End(end) = &record {
                // Dispatch already validated and observed this completed
                // payload. Its H0 copy is not a second wire item or tap.
                if let Some(mut completed) =
                    crate::events::project_journal_end_payload(end, descriptors)
                {
                    completed.joint_resource = resource;
                    h0_origins.borrow_mut().push(H0Origin {
                        wire_index: index,
                        allocation: None,
                        quiet: false,
                    });
                    ordinary.borrow_mut().push(completed);
                }
            }
            ordered
                .borrow_mut()
                .push(JournalIngestItem::Journal(record));
            journal_count.set(journal_count.get() + 1);
            ControlFlow::Continue(())
        };
        let before_malformed = drain.malformed();
        let read_result = read(
            drain,
            descriptors,
            work,
            &mut deliver_ordinary,
            &mut deliver_journal,
        );
        let poll = match read_result {
            Ok(poll) => poll,
            Err(_) => {
                // BUSY/error before a terminal cut is an irreversible audit
                // failure; retain every original already collected for disposal.
                self.audit.counter_error = true;
                crate::events::DispatchPoll {
                    attempted: (journal_count.get()
                        + ordinary_wire_count.get()
                        + drain.malformed().saturating_sub(before_malformed))
                        as usize,
                    backlog: true,
                }
            }
        };
        self.attempted += poll.attempted;
        self.audit.ingested += journal_count.get();
        self.audit.ordinary += ordinary_wire_count.get();
        self.observe_counters(drain.malformed(), drain.discarded());
        let _ = self.observe_fault(fault.fault_epoch());
        poll
    }

    #[allow(clippy::too_many_arguments)] // Collection borrows each retained owner separately.
    fn resource_for_record(
        record: &JournalRecord,
        invocations: &mut Vec<RawInvocation>,
        ledger: &mut StagingLedger,
        open: &BTreeMap<JournalNativeKey, OpenEntry>,
        producers: &SessionDrainProducers,
        tainted: &BTreeSet<(u64, u64)>,
        absent: &BTreeMap<((u64, u64), JournalNativeKey), u32>,
        refused: &mut bool,
    ) -> Option<JointResourceOrigin> {
        let key = match record {
            JournalRecord::Begin(begin) => (begin.thread(), begin.sequence()),
            JournalRecord::End(end) => (end.thread(), end.sequence()),
            JournalRecord::Abandon(abandon) => (abandon.thread(), abandon.sequence()),
        };
        let current = invocations
            .iter()
            .position(|entry| (entry.begin.thread(), entry.begin.sequence()) == key);
        if let JournalRecord::Begin(begin) = record {
            if let Some(at) = current {
                invocations[at].poisoned = true;
                *refused = true;
                return None;
            }
            // A retained BEGIN is an original observation, never permission
            // to merge a newly presented duplicate with that observation.
            if open.contains_key(&key) || invocations.len() == invocations.capacity() {
                *refused = true;
                return None;
            }
            match ledger.reserve_raw(producers) {
                Ok(reservation) => invocations.push(RawInvocation {
                    begin: *begin,
                    reservation,
                    terminal: false,
                    poisoned: false,
                    owns_raw: true,
                }),
                Err(_) => *refused = true,
            }
            return None;
        }
        let at = match current {
            Some(at) => at,
            None => {
                let Some(entry) = open.get(&key) else {
                    // A terminal whose BEGIN the journal deliberately
                    // released grants no resource but never refuses: a
                    // tainted image's refused BEGIN or a disposed
                    // unclaimable original. Ingest already disposes
                    // the terminal as expected-absent; refusing here
                    // would void the whole collection
                    // (ResourceUnavailable) for image-local noise.
                    // Under exit churn that voids every pass and no
                    // birth ever seals. A descriptor-bearing END whose
                    // function contradicts its release record is new
                    // contradiction evidence, not expected fallout: it
                    // refuses like an unreleased terminal (the journal
                    // taints with EndBeginMismatch). Matching and
                    // descriptor-less terminals still dispose.
                    let image = match record {
                        JournalRecord::End(end) => {
                            let base = end.payload_base();
                            (base.event.image.task_cookie, base.event.image.exec_id)
                        }
                        JournalRecord::Abandon(abandon) => {
                            (abandon.image_cookie(), abandon.image_exec())
                        }
                        JournalRecord::Begin(_) => {
                            unreachable!("begin records return above")
                        }
                    };
                    if tainted.contains(&image) {
                        return None;
                    }
                    if let Some(released) = absent.get(&(image, key)) {
                        let mismatch = match record {
                            JournalRecord::End(end) => {
                                end_tail_function(end).is_some_and(|carried| carried != *released)
                            }
                            _ => false,
                        };
                        if !mismatch {
                            return None;
                        }
                    }
                    *refused = true;
                    return None;
                };
                let Some(reservation) = entry.raw_resource else {
                    *refused = true;
                    return None;
                };
                if entry.end.is_some()
                    || entry.abandon.is_some()
                    // END after an ordinary return violates never-both.
                    // ABANDON-9 instead disposes that exact retained return;
                    // it borrows the existing reservation without a Raw role.
                    || (matches!(record, JournalRecord::End(_))
                        && entry.corroborated_return.is_some())
                    || invocations.len() == invocations.capacity()
                    || !ledger.matches_reservation(&reservation)
                {
                    *refused = true;
                    return None;
                }
                invocations.push(RawInvocation {
                    begin: entry.begin,
                    reservation,
                    terminal: false,
                    poisoned: false,
                    owns_raw: false,
                });
                invocations.len() - 1
            }
        };
        let entry = &mut invocations[at];
        if entry.terminal || entry.poisoned || !ledger.matches_reservation(&entry.reservation) {
            *refused = true;
            entry.poisoned = true;
            return None;
        }
        entry.terminal = true;
        let JournalRecord::End(end) = record else {
            return None;
        };
        if entry.begin.no_end() || !end_agrees_with_begin(&entry.begin, end) {
            *refused = true;
            entry.poisoned = true;
            return None;
        }
        Some(JointResourceOrigin {
            reservation: entry.reservation,
            native: producers.native_domain(),
            events: producers.events_id(),
            invocation: key,
        })
    }

    /// Dispose only this allocation, after its ordinary facts reached actual
    /// H0. Capacity/terminal loss may end raw custody while H0 retains its own
    /// unresolved original; that is loss, never provider completion.
    #[cfg_attr(not(test), allow(dead_code))] // Staged negative-machine port, before ordinary Joint activation.
    #[allow(clippy::result_large_err)] // Refusal preserves the unchanged original and paid buffers.
    pub(crate) fn dispose_without_ingest(
        self,
        owner: &mut JointCaptureOwner,
        producers: &SessionDrainProducers,
        reason: RawDisposeReason,
    ) -> Result<RawDisposition, (Self, RawQuantumRefusal)> {
        if let Err(refusal) = self.validate_owner(&owner.adapter, producers) {
            return Err((self, refusal));
        }
        if !self.ordinary.is_empty()
            || (!self.h0_origins.is_empty() && !self.h0_reported)
            || (self.h0_pending && reason == RawDisposeReason::NoAdmission)
            || self.cuts.as_ref().is_some_and(|cuts| cuts.poll.is_none())
        {
            return Err((self, RawQuantumRefusal::H0Undelivered));
        }
        if reason == RawDisposeReason::Empty
            && (!self.ordered.is_empty()
                || self.attempted != 0
                || self.collection_failed()
                || self.resource_refused)
        {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        // These originals already belong to the ingested two-negative union.
        // Raw disposal cannot erase them or introduce an unretained third cause.
        if owner.adapter.has_s1only_subjects() {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        let storage = (|| {
            let bytes =
                super::joint_audit::raw_disposition_storage_bound(&owner.adapter, &owner.model)
                    .ok_or(RawQuantumRefusal::Capacity)?;
            owner
                .adapter
                .ledger
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map(|storage| (bytes, storage))
                .map_err(RawQuantumRefusal::Resource)
        })();
        let (prepaid_bytes, storage) = match storage {
            Ok(storage) => storage,
            Err(reason) => return Err((self, reason)),
        };
        let contiguous = self.contiguous_stream(&owner.adapter);
        let overflow = owner
            .adapter
            .consumed_through
            .checked_add(self.ordered.len() as u64)
            .is_none();
        let unlocalized = self.collection_failed()
            || (self.cuts.is_some() && !contiguous)
            || owner.adapter.stopped
            || owner.adapter.invalidated
            || owner
                .adapter
                .last_fault
                .is_some_and(|last| last != self.audit.fault_before)
            || overflow
            || self.affecting_images().any(|image| image.0 == 0);
        let affecting = self.affecting_images().next().is_some();
        // Before any journal key exists, no image in a disposed quantum
        // is provably another caller's (there is no bound caller to
        // differ from), so the localized refusal must not taint it: the
        // interval is fenced as loss below instead, and a process that
        // binds later can still enter Joint above that fence. An image
        // with a BEGIN still open in this quantum is quarantined only
        // up to that fence (ruling O6-2b, superseding the O6-2
        // permanence): each open call is counted, named loss, its
        // terminal is expected-absent, and the next admission that
        // binds above the fence lifts the quarantine, so the image
        // recovers from fresh proof instead of never entering Joint.
        let pre_key = !unlocalized && owner.adapter.keys.is_empty();
        let pregrant_open: Vec<((u64, u64), super::JournalNativeKey, u32)> = if pre_key {
            self.invocations
                .iter()
                .filter(|invocation| !invocation.terminal)
                .map(|invocation| {
                    (
                        super::JournalAdapter::image_of_begin(&invocation.begin),
                        (invocation.begin.thread(), invocation.begin.sequence()),
                        invocation.begin.descriptor() - 1,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        // One pass: exact per-image open counts, in image order.
        let mut open_counts: std::collections::BTreeMap<(u64, u64), u64> =
            std::collections::BTreeMap::new();
        for (image, _, _) in &pregrant_open {
            *open_counts.entry(*image).or_default() += 1;
        }
        let pregrant_losses: Vec<u64> = open_counts.values().copied().collect();
        let open_images: std::collections::BTreeSet<(u64, u64)> =
            open_counts.keys().copied().collect();
        // The disposal's own fence: every item below consumes one
        // position (overflow is unlocalized, so never pre-key).
        let pregrant_fence = (*owner.adapter.voided_through).max(
            owner
                .adapter
                .consumed_through
                .saturating_add(self.ordered.len() as u64),
        );
        // Diagnostic-only (Task 0): snapshot the invalidation flag before
        // the refusal below, so the break arm can tell a disposal that
        // newly voided the stream from one that found it already void.
        let was_invalidated = owner.adapter.invalidated;
        let failure = (unlocalized || affecting).then(|| {
            let gap = if overflow {
                JournalGap::CutExhausted
            } else {
                self.disposal_gap(&owner.adapter, unlocalized)
            };
            if pre_key {
                let gap = if reason == RawDisposeReason::NoAdmission {
                    JournalGap::PregrantNonAdmission
                } else {
                    JournalGap::PregrantRawLoss
                };
                owner.adapter.refuse_pregrant_disposed_raw(
                    &mut owner.model,
                    &pregrant_open,
                    pregrant_fence,
                    gap,
                )
            } else {
                owner.adapter.refuse_disposed_raw_deferred(
                    &mut owner.model,
                    self.affecting_images(),
                    unlocalized,
                    gap,
                )
            }
        });
        // Every increment corresponds to this original consumed wire item.
        // There is no H8 dispatch, claim, grant or synthetic terminal. Keep
        // first-affecting sightings monotonic, including fork children.
        for (item, quiet, _) in self.classified_items() {
            let item_open = match item {
                super::JournalIngestItem::Journal(record) => match record {
                    super::JournalRecord::Begin(begin) => {
                        open_images.contains(&super::JournalAdapter::image_of_begin(begin))
                    }
                    super::JournalRecord::End(end) => open_images.contains(&super::end_image(end)),
                    super::JournalRecord::Abandon(abandon) => {
                        open_images.contains(&(abandon.image_cookie(), abandon.image_exec()))
                    }
                },
                super::JournalIngestItem::Ordinary(record) => {
                    let event = &record.base.event;
                    open_images.contains(&(event.image.task_cookie, event.image.exec_id))
                        || open_images
                            .contains(&(event.child_image.task_cookie, event.child_image.exec_id))
                }
            };
            if pre_key && !item_open {
                owner.adapter.note_disposed_without_sighting();
            } else {
                let _ = owner.adapter.note_consumed_item(item, quiet);
            }
        }
        if pre_key && affecting {
            // The disposed affecting records are lost history: fence
            // the whole consumed interval so no later birth or seal
            // can certify across it.
            let fenced = (*owner.adapter.voided_through).max(owner.adapter.consumed_through);
            debug_assert_eq!(
                fenced, pregrant_fence,
                "the quarantine evidence is the fence"
            );
            *owner.adapter.voided_through.edit() = fenced;
        }
        if contiguous && !unlocalized {
            owner.adapter.stream_boundary = self.cuts.as_ref().and_then(|cuts| cuts.end.clone());
        } else if !self.ordered.is_empty() || self.collection_failed() {
            owner.adapter.stream_broken = true;
            // Diagnostic-only (Task 0): the dispose side recorded a break.
            owner.adapter.note_break_dispose();
        } else if owner.adapter.invalidated && !was_invalidated {
            // Diagnostic-only (Task 0): this disposal newly invalidated
            // the stream (an empty quantum after the fault moved, an
            // overflow, ...) — staged custody is voided although the
            // stream flag stays clear. Count it as a dispose-side void
            // so the source split stays complete. Behavior unchanged:
            // only the counter moves; stream_broken is not set here.
            owner.adapter.note_break_dispose();
        }
        if unlocalized {
            owner.adapter.last_audit_failure = Some(owner.adapter.consumed_through);
        }
        let frontier = owner.adapter.consumed_frontier();
        let raw = self.release_storage(&mut owner.adapter.ledger);
        Ok(RawDisposition {
            raw,
            frontier,
            reason,
            failure,
            pregrant_losses,
            prepaid_bytes,
            _storage: storage,
        })
    }

    /// Consume the original wire sequence once after actual H0 disposition.
    /// Resource custody alone never binds a drain: the caller must first mint
    /// and bind the existing admission-based grant from these SAME producers.
    /// Refusal returns the unchanged owner, including all paid buffers.
    #[allow(clippy::result_large_err)] // Cold refusal path: returns the unchanged owner with its paid buffers; boxing would churn the ownership contract.
    pub(crate) fn ingest(
        self,
        adapter: &mut JournalAdapter,
        producers: &SessionDrainProducers,
        grant: &SessionDrainGrant,
    ) -> Result<IngestedRaw, (Self, RawQuantumRefusal)> {
        let refusal = if let Err(refusal) = self.ready_for_ingest(adapter, producers) {
            Some(refusal)
        } else if grant.domain_tag != producers.native_domain().journal_tag()
            || grant.events_id != producers.events_id()
            || adapter.drain_pins.get(&grant.domain_tag) != Some(&grant.events_id)
        {
            Some(RawQuantumRefusal::DrainUnbound)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Err((self, refusal));
        }
        let clean_stream = self.contiguous_stream(adapter);
        if !clean_stream {
            adapter.stream_broken = true;
            // Diagnostic-only (Task 0): the ingest side recorded a break.
            adapter.note_break_ingest();
        }
        for (item, quiet, origin) in self.classified_items() {
            let resource = match item {
                JournalIngestItem::Journal(JournalRecord::Begin(begin)) => self
                    .invocations
                    .iter()
                    .find(|entry| entry.owns_raw && entry.begin.bytes() == begin.bytes())
                    .map(|entry| entry.reservation),
                _ => None,
            };
            let disposition = adapter.ingest_any_from_raw(*item, resource, quiet);
            if disposition == super::JournalDisposition::EndStaged
                && let JournalIngestItem::Journal(JournalRecord::End(end)) = item
            {
                // This is the only production origin transfer: the same
                // charged H0 table and exact successfully retained END.
                let mut entry = adapter
                    .open
                    .get_mut(&(end.thread(), end.sequence()))
                    .expect("the actual END was just retained");
                assert!(entry.collected_origin.is_none());
                entry.collected_origin = origin;
            }
        }
        if clean_stream {
            adapter.stream_boundary = self.cuts.as_ref().and_then(|cuts| cuts.end.clone());
        }
        let frontier = adapter.consumed_frontier();
        let raw = self.release_storage(&mut adapter.ledger);
        Ok(IngestedRaw { raw, frontier })
    }

    /// Transfer fixed provenance after every physical raw copy has dropped;
    /// release only memberships this allocation actually owns, then its lease.
    fn release_storage(self, ledger: &mut StagingLedger) -> RawProvenance {
        // Preserve IDs on the stack, then actually drop every physical raw
        // copy before removing Raw memberships. The quantum's lease is last.
        let mut releases = [None; super::MAX_UNSETTLED_STAGED];
        for (slot, entry) in releases.iter_mut().zip(&self.invocations) {
            if entry.owns_raw {
                *slot = Some(entry.reservation);
            }
        }
        let collection = JournalCollection {
            resource_refused: self.resource_refused,
            ..self.audit
        };
        drop(self.ordered);
        drop(self.ordinary);
        drop(self.h0_origins);
        drop(self.invocations);
        for reservation in releases.iter().flatten() {
            ledger.release_raw(reservation);
        }
        drop(self._charge);
        RawProvenance {
            identity: self.identity,
            collection,
            producers: self.producers,
            ledger: self.ledger_generation.expect("validated original ledger"),
            cuts: self.cuts,
        }
    }

    /// Collect validated original records through the actual retained cursor.
    /// Reserve both arrays from the capture's existing pool BEFORE allocation,
    /// fault reads or polling. Refusal leaves the cursor untouched. Comparing
    /// the retained producer pair here establishes only wire custody: the
    /// existing admission-based SessionDrainGrant remains necessary for ingest.
    #[cfg(test)]
    pub(crate) fn collect<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<Self, RawQuantumRefusal> {
        Self::collect_inner(
            drain,
            descriptors,
            limit,
            fault,
            producers,
            reserve,
            None,
            limit.min(1_024),
        )
    }

    #[allow(clippy::too_many_arguments)] // One retained cursor, pool and resource owner, no second handle.
    pub(crate) fn collect_with_adapter<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<Self, RawQuantumRefusal> {
        if drain.domain_id() != producers.events_id() {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if !adapter.bind_resource_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if adapter.ledger.generation().is_none() {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        adapter
            .ledger
            .prepare_capacity()
            .map_err(RawQuantumRefusal::Ledger)?;
        Self::collect_inner(
            drain,
            descriptors,
            limit,
            fault,
            producers,
            reserve,
            Some((
                &mut adapter.ledger,
                &adapter.open,
                producers,
                &adapter.tainted_images,
                &adapter.derived_absent,
            )),
            limit.min(1_024),
        )
    }

    #[allow(clippy::too_many_arguments)] // Common allocation path for the marked legacy fixture and actual owner.
    fn collect_inner<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        resources: Option<ResourceContext<'_>>,
        initial_work: usize,
    ) -> Result<Self, RawQuantumRefusal> {
        if drain.domain_id() != producers.events_id() {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if !(1..=LIVE_POLL_QUANTUM).contains(&limit) {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        let identity = NEXT_RAW_QUANTUM
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map(|last| RawQuantumIdentity(last + 1))
            .map_err(|_| RawQuantumRefusal::IdentityExhausted)?;
        let charge = reserve(Self::storage_bytes(limit)).map_err(RawQuantumRefusal::Resource)?;
        let mut ordered = Vec::new();
        let mut ordinary = Vec::new();
        let mut h0_origins = Vec::new();
        let mut invocations = Vec::new();
        ordered
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        ordinary
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        h0_origins
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        invocations
            .try_reserve_exact(limit.min(super::MAX_UNSETTLED_STAGED))
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        // Capacity is the requested allocation, not an advisory callback
        // limit. Refuse an allocator over-reservation before touching EVENTS.
        if ordered.capacity() != limit
            || ordinary.capacity() != limit
            || h0_origins.capacity() != limit
            || invocations.capacity() != limit.min(super::MAX_UNSETTLED_STAGED)
        {
            return Err(RawQuantumRefusal::Allocation);
        }
        let fault_before = fault.fault_epoch().map_err(RawQuantumRefusal::Fault)?;
        if fault_before > u64::from(u32::MAX) {
            return Err(RawQuantumRefusal::Fault(FaultReadError::Saturated));
        }
        let malformed_seen = drain.malformed();
        let discarded_seen = drain.discarded();
        let audit = JournalCollection {
            ingested: 0,
            ordinary: 0,
            malformed_delta: 0,
            discarded_delta: 0,
            counter_error: malformed_seen == u64::MAX || discarded_seen == u64::MAX,
            resource_refused: false,
            fault_before,
            fault_after: fault_before,
            fault_error: None,
            drain_domain: drain.domain_id(),
            h0_allocated_below: 0,
        };
        let mut retained = Self {
            identity,
            ordered,
            ordinary,
            audit,
            native: producers.native_domain(),
            producers: producers.clone(),
            descriptors: *descriptors,
            capacity: limit,
            attempted: 0,
            malformed_seen,
            discarded_seen,
            h0_origins,
            h0_delivered: 0,
            completed_delivered: false,
            h0_pending: false,
            h0_reported: false,
            h0_owner: None,
            finish: None,
            invocations,
            ledger_generation: resources
                .as_ref()
                .and_then(|(ledger, _, _, _, _)| ledger.generation()),
            resource_refused: false,
            cuts: None,
            _charge: charge,
        };
        if initial_work != 0 {
            retained.poll_slice(drain, descriptors, initial_work, fault, resources);
        }
        Ok(retained)
    }
}

#[cfg(test)]
#[path = "tests/raw_disposition_tests.rs"]
mod raw_disposition_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};
    use p11scope_ebpf_common::Event;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    use std::cell::Cell;

    struct FaultProbe(Cell<u64>);
    impl FaultEpoch for FaultProbe {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let epoch = self.0.get();
            self.0.set(epoch + 1);
            Ok(epoch)
        }
    }

    pub(super) fn producers(events: &EventsDomain) -> SessionDrainProducers {
        SessionDrainProducers::test_pair(NativeDomainId::mint(), events.clone())
    }

    pub(super) struct SteadyFault(pub(super) Cell<Option<FaultReadError>>);
    impl FaultEpoch for SteadyFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            self.0.get().map_or(Ok(7), Err)
        }
    }

    struct ArrivingRecords(std::rc::Rc<RefCell<std::collections::VecDeque<Vec<u8>>>>);
    impl RecordSource for ArrivingRecords {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            self.0.borrow_mut().pop_front()
        }
    }

    fn resource_adapter(pool: &SemanticResourcePool) -> JournalAdapter {
        JournalAdapter::with_ledger(
            crate::semantics_objects::journal::JournalLimits::policy(),
            StagingLedger::with_resources(pool.reserver()),
        )
    }

    /// The overload allowlist, pinned per refusal: resource exhaustion
    /// and transient staging contention type as overload; every
    /// ownership, cursor, sequencing and proof refusal stays internal.
    /// The classifier match is exhaustive, so a new variant fails to
    /// compile until it picks a side; this table then pins the choice.
    #[test]
    fn raw_quantum_refusal_overload_shape_table() {
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        let resource = RawQuantumRefusal::Resource(SemanticResourceRefusal {
            limit_bytes: 1,
            requested_bytes: 2,
        });
        let cases: &[(RawQuantumRefusal, bool)] = &[
            (RawQuantumRefusal::Capacity, true),
            (RawQuantumRefusal::Allocation, true),
            (resource, true),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::Full,
                ),
                true,
            ),
            (RawQuantumRefusal::Admission, true),
            (RawQuantumRefusal::ForeignDescriptors, false),
            (RawQuantumRefusal::ForeignDrain, false),
            (RawQuantumRefusal::ForeignCapture, false),
            (RawQuantumRefusal::ForeignLedger, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::ReplayRefused,
                ),
                false,
            ),
            (RawQuantumRefusal::DrainUnbound, false),
            (RawQuantumRefusal::H0Active, false),
            (RawQuantumRefusal::H0Undelivered, false),
            (RawQuantumRefusal::IdentityExhausted, false),
            (RawQuantumRefusal::InvalidLimit, false),
            (RawQuantumRefusal::StaleFrontier, false),
            (RawQuantumRefusal::DispositionMismatch, false),
            (RawQuantumRefusal::H3Undisposed, false),
            (RawQuantumRefusal::ClosureStale, false),
            (RawQuantumRefusal::Stopped, false),
            (
                RawQuantumRefusal::Cut(crate::semantics_objects::journal::BirthCutRefusal::Gap),
                false,
            ),
            (
                RawQuantumRefusal::Cursor(crate::events::EventsCutRefusal::Exhausted),
                false,
            ),
            (
                RawQuantumRefusal::Fault(
                    crate::semantics_objects::journal::FaultReadError::Unreadable,
                ),
                false,
            ),
        ];
        assert_eq!(cases.len(), 23, "one row per refusal variant");
        for (refusal, overload) in cases {
            assert_eq!(
                refusal.is_overload_shaped(),
                *overload,
                "overload shape of {}",
                refusal.code()
            );
        }
    }

    /// The owner-refusal set is pinned: exactly the `validate_owner`
    /// refusals re-raise untouched through the D2 wrapper. The
    /// classifier match is exhaustive, so a new variant fails to
    /// compile until it picks a side; this table then pins the choice.
    #[test]
    fn raw_quantum_refusal_owner_table() {
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        let resource = RawQuantumRefusal::Resource(SemanticResourceRefusal {
            limit_bytes: 1,
            requested_bytes: 2,
        });
        let cases: &[(RawQuantumRefusal, bool)] = &[
            (RawQuantumRefusal::ForeignCapture, true),
            (RawQuantumRefusal::ForeignLedger, true),
            (RawQuantumRefusal::StaleFrontier, true),
            (RawQuantumRefusal::ForeignDescriptors, false),
            (RawQuantumRefusal::ForeignDrain, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::ReplayRefused,
                ),
                false,
            ),
            (RawQuantumRefusal::DrainUnbound, false),
            (RawQuantumRefusal::Capacity, false),
            (RawQuantumRefusal::Allocation, false),
            (resource, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::Full,
                ),
                false,
            ),
            (RawQuantumRefusal::Admission, false),
            (RawQuantumRefusal::H0Active, false),
            (RawQuantumRefusal::H0Undelivered, false),
            (RawQuantumRefusal::IdentityExhausted, false),
            (RawQuantumRefusal::InvalidLimit, false),
            (RawQuantumRefusal::DispositionMismatch, false),
            (RawQuantumRefusal::H3Undisposed, false),
            (RawQuantumRefusal::ClosureStale, false),
            (RawQuantumRefusal::Stopped, false),
            (
                RawQuantumRefusal::Cut(crate::semantics_objects::journal::BirthCutRefusal::Gap),
                false,
            ),
            (
                RawQuantumRefusal::Cursor(crate::events::EventsCutRefusal::Exhausted),
                false,
            ),
            (
                RawQuantumRefusal::Fault(
                    crate::semantics_objects::journal::FaultReadError::Unreadable,
                ),
                false,
            ),
        ];
        assert_eq!(cases.len(), 23, "one row per refusal variant");
        for (refusal, owner) in cases {
            assert_eq!(
                refusal.is_owner_refusal(),
                *owner,
                "owner shape of {}",
                refusal.code()
            );
        }
    }

    #[test]
    fn joint_raw_quantum_rejects_equal_id_foreign_producers() {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xb221);
        let retained = producers(&events);
        let equal_id_foreign = SessionDrainProducers::test_pair(
            retained.native_domain(),
            EventsDomain::test_standin(events.id()),
        );
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
        let raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &rows,
            4,
            None,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert!(raw.matches_producers(&retained.clone()));
        assert!(
            !raw.matches_producers(&equal_id_foreign),
            "an equal map ID cannot replace the original producer allocation"
        );
        assert_eq!(
            raw.ready_for_ingest(&adapter, &equal_id_foreign),
            Err(RawQuantumRefusal::ForeignCapture)
        );
        assert_eq!(
            raw.ready_for_ingest(&adapter, &retained),
            Err(RawQuantumRefusal::H0Undelivered)
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert_eq!(adapter.consumed_through_for_test(), 0);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn joint_bound_continuation_keeps_original_cut_and_rejects_foreign_cursor() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xb113);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 2),
            events.clone(),
        );
        let mut raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &rows,
            4,
            None,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let original = raw.birth_cut().unwrap().clone();
        let capacities = raw.retained_capacities();
        let mut foreign =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        assert_eq!(
            raw.continue_bounded_with_adapter(
                &mut foreign,
                &rows,
                1,
                None,
                &fault,
                &retained,
                &mut adapter
            ),
            Err(RawQuantumRefusal::ForeignDrain)
        );
        assert_eq!(
            foreign.source().remaining(),
            1,
            "same map allocation is not the original cursor"
        );
        drain.source_mut().push_record(end.to_vec());
        let stop = crate::events::event_drain_positions(&drain).producer;
        let poll = raw
            .continue_bounded_with_adapter(
                &mut drain,
                &rows,
                1,
                Some(stop),
                &fault,
                &retained,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(poll.attempted, 1);
        assert_eq!(raw.ordered.len(), 2);
        assert_eq!(raw.ordinary.len(), 1);
        assert_eq!(raw.retained_capacities(), capacities);
        assert!(raw.birth_cut().unwrap().same_stream(&original));
        assert_eq!(raw.birth_cut().unwrap().ordinal, original.ordinal);
        assert!(
            raw.cuts
                .as_ref()
                .unwrap()
                .end
                .as_ref()
                .unwrap()
                .is_drained()
        );
        assert!(!raw.collection_failed());
    }

    #[test]
    fn joint_resource_1024_original_origins_share_all_five_roles_without_growth() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begins: Vec<_> = (1..=1_024)
            .map(|thread| begin_bytes(thread, 1, function_id("C_Sign"), 0))
            .collect();
        let records = begins.iter().map(|begin| begin.to_vec()).chain(
            begins
                .iter()
                .map(|begin| end_bytes_absent(begin, 0, ENTRY_NS + 100).to_vec()),
        );
        let events = EventsDomain::test_standin(0xf101);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 2_048), events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut quantum = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4_096,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert_eq!(adapter.ledger.census(), 1_024);
        let (poll, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            quantum
                .continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1_024,
                    &fault,
                    &retained,
                    &mut adapter,
                )
                .unwrap()
        });
        assert_eq!(poll.attempted, 1_024);
        assert_eq!(allocations, 0);
        assert!(!quantum.resource_refused);
        let ((), allocations, _) = crate::test_alloc::count_allocs_during(|| {
            for (index, completed) in quantum.ordinary.iter().enumerate() {
                let origin = completed
                    .joint_resource
                    .as_ref()
                    .expect("same original END");
                assert!(origin.matches_producers(&retained));
                assert_eq!(origin.invocation, (index as u64 + 1, 1));
                let ticket = index as u64 + 1;
                adapter
                    .ledger
                    .charge_h8open_from_raw(ticket, 100, origin.reservation())
                    .unwrap();
                let h8 = adapter.ledger.h8_reservation(ticket).unwrap();
                adapter
                    .ledger
                    .charge_model_from_open(ticket, 200, &h8)
                    .unwrap();
                let staged = adapter
                    .ledger
                    .charge_collected(retained.native_domain(), ticket, 300, Some(origin))
                    .unwrap();
                adapter
                    .ledger
                    .mint_keyassoc_from_stage(400, Some(&staged))
                    .unwrap();
            }
        });
        assert_eq!(allocations, 0);
        assert_eq!(adapter.ledger.census(), 1_024);
        assert_eq!(adapter.ledger.staged(), 1_024);
        assert_eq!(quantum.audit.ingested, 2_048);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(drain.source().remaining(), 0);
        // This is actual collector + actual pool/role bookkeeping. It does
        // not pretend to run H0 admission, C2, model/container allocation or
        // native Session completion; those retain separate positive gates.
    }

    #[test]
    fn joint_resource_4097_refuses_before_member_allocation_and_preserves_wire_audit() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begins: Vec<_> = (1..=4_097)
            .map(|thread| begin_bytes(thread, 1, function_id("C_Sign"), 0))
            .collect();
        // Eight ends ride behind the refused begin: the drain continues
        // past the refusal and pairs across the quantum boundary. (One
        // quantum attempts at most 4,096 records, so the 4,097-begins
        // intake spans two quanta.)
        let records = begins.iter().map(|begin| begin.to_vec()).chain(
            begins[..8]
                .iter()
                .map(|begin| end_bytes_absent(begin, 0, ENTRY_NS + 100).to_vec()),
        );
        let events = EventsDomain::test_standin(0xf102);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 4_105), events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4_096,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        for _ in 0..3 {
            first
                .continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1_024,
                    &fault,
                    &retained,
                    &mut adapter,
                )
                .unwrap();
        }
        assert_eq!(adapter.ledger.census(), 4_096);
        let (_, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            let second = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4_096,
                &fault,
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(second.resource_refused);
            assert_eq!(
                second.ordinary.len(),
                8,
                "ends pair across the quantum boundary"
            );
            assert_eq!(second.audit.ingested, 9);
            assert_eq!(second.audit.malformed_delta, 0);
            assert_eq!(second.audit.discarded_delta, 0);
            assert!(!second.audit.counter_error);
        });
        // Four constructor vec reserves; the refused begin and the eight
        // ends allocate nothing.
        assert_eq!(allocations, 4);
        assert_eq!(adapter.ledger.census(), 4_096);
        assert_eq!(first.ordinary.len(), 0);
        assert_eq!(first.audit.ingested, 4_096);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn joint_resource_duplicate_and_mismatched_terminals_mint_no_additional_origin() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        for mismatch in [false, true] {
            let mut begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
            let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
            if mismatch {
                // Keep two independently valid records, but change the
                // original BEGIN's repeated session evidence.
                begin[80..88].copy_from_slice(&7u64.to_le_bytes());
            }
            let events = EventsDomain::test_standin(0xf103);
            let retained = producers(&events);
            let mut drain = EventDrain::over_domain(
                ScriptedRecords::records([begin.to_vec(), end.to_vec(), end.to_vec()], 3),
                events,
            );
            let pool = SemanticResourcePool::default();
            let mut adapter = resource_adapter(&pool);
            let quantum = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4,
                &SteadyFault(Cell::new(None)),
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(quantum.resource_refused);
            assert_eq!(quantum.ordinary.len(), 2);
            assert_eq!(quantum.ordinary[0].joint_resource.is_some(), !mismatch);
            assert!(quantum.ordinary[1].joint_resource.is_none());
            assert_eq!(adapter.ledger.census(), 1);
            assert_eq!(quantum.audit.malformed_delta, 0);
        }
    }

    #[test]
    fn joint_resource_tainted_cross_quantum_terminal_grants_nothing_without_refusal() {
        // KEYROWS-CHURN R2: a tainted image's BEGIN is refused at ingest
        // and never opens; when its cross-quantum END arrives (a
        // short-lived process's exit terminal), collection grants no
        // resource but must NOT refuse. Refusing voids the whole
        // collection (ResourceUnavailable) for image-local noise the
        // journal already disposes as expected-absent — under exit
        // churn this voids every pass and no birth ever seals.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf103);
        let retained = producers(&events);
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        adapter.refuse_other_caller_image((COOKIE, EXEC));
        assert!(adapter.image_refused((COOKIE, EXEC)));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!first.resource_refused);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !second.resource_refused,
            "a tainted image's terminal must not void the collection"
        );
        assert_eq!(second.ordinary.len(), 1);
        assert!(second.ordinary[0].joint_resource.is_none());
    }

    #[test]
    fn joint_resource_tainted_cross_quantum_abandon_grants_nothing_without_refusal() {
        // Sibling site of the tainted-END twin: a tainted image's
        // cross-quantum ABANDON (a short-lived process's exit abandon)
        // grants no resource but must NOT refuse either.
        use crate::semantics_objects::journal::tests::{
            COOKIE, EXEC, abandon_bytes, begin_bytes, function_id,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf103);
        let retained = producers(&events);
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        adapter.refuse_other_caller_image((COOKIE, EXEC));
        assert!(adapter.image_refused((COOKIE, EXEC)));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!first.resource_refused);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([abandon.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !second.resource_refused,
            "a tainted image's abandon must not void the collection"
        );
    }

    #[test]
    fn joint_resource_untainted_derived_absent_end_grants_nothing_without_refusal() {
        // I1: on an UNTAINTED image, a void-wiped neutral BEGIN's END
        // is derived-absent: collection grants no resource but must
        // NOT refuse (the journal already disposes it as
        // expected-absent). Sparing here is the absence working as
        // intended.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf110);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!start.resource_refused);
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the wiped image stays untainted"
        );
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !terminal.resource_refused,
            "a derived-absent END must not void the collection"
        );
        assert_eq!(terminal.ordinary.len(), 1);
        assert!(terminal.ordinary[0].joint_resource.is_none());
    }

    #[test]
    fn joint_resource_untainted_unmatched_end_without_absence_refuses() {
        // I1: an unmatched END with no derived absence on an untainted
        // image still refuses (voids): sparing is the absence working
        // as intended, never a blanket excuse for unknown terminals.
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf111);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            terminal.resource_refused,
            "an unmatched END without absence must refuse"
        );
    }

    #[test]
    fn joint_resource_consumed_absent_end_duplicate_refuses() {
        // I1: derived absence is consumed on arrival. A second collect
        // of the same END after the journal consumed its excuse finds
        // no absence and refuses: duplicates still void.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf112);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events.clone());
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !first.resource_refused,
            "precondition: the absent END is spared once"
        );
        assert_eq!(
            adapter.ingest_any_from_raw(first.ordered[0], None, false),
            super::super::JournalDisposition::Contradiction(
                super::super::JournalContradiction::TerminalBeforeBegin
            )
        );
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the consumed excuse taints nothing"
        );
        drop(first);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            second.resource_refused,
            "a duplicate END after consumption must refuse"
        );
    }

    #[test]
    fn joint_resource_void_wiped_wrong_descriptor_end_refuses_collection() {
        // Collection seam: a void-wiped BEGIN releases its call, so a
        // matching late END disposes — but a descriptor-bearing END
        // for another function is independent mismatch evidence, and
        // the collection refuses it instead of disposing.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf1a0);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_DestroyObject"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let foreign = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
        let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the wiped image stays untainted"
        );
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            terminal.resource_refused,
            "a wrong-descriptor END after a wipe must refuse the collection"
        );
    }

    #[test]
    fn joint_resource_foreign_session_events_and_ledger_refuse_before_mutation() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xf104);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut quantum = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let origin = quantum.ordinary[0].joint_resource.unwrap();
        for foreign in [
            SessionDrainProducers::test_pair(NativeDomainId::mint(), events),
            SessionDrainProducers::test_pair(
                retained.native_domain(),
                EventsDomain::test_standin(0xf105),
            ),
        ] {
            let before = pool.snapshot().charged_bytes;
            let (result, allocations, _) = crate::test_alloc::count_allocs_during(|| {
                quantum.continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1,
                    &fault,
                    &foreign,
                    &mut adapter,
                )
            });
            assert_eq!(result, Err(RawQuantumRefusal::ForeignCapture));
            assert_eq!(allocations, 0);
            assert_eq!(pool.snapshot().charged_bytes, before);
            assert_eq!(adapter.ledger.census(), 1);
        }
        let mut other = resource_adapter(&pool);
        let (result, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            other
                .ledger
                .charge_collected(retained.native_domain(), 1, 1, Some(&origin))
        });
        assert!(matches!(
            result,
            Err(super::super::LedgerRefusal::ReplayRefused)
        ));
        assert_eq!(allocations, 0);
        assert_eq!(other.ledger.census(), 0);
        assert_eq!(quantum.audit.ingested, 2);
        assert!(!quantum.h0_reported);
        assert_eq!(
            quantum.ready_for_ingest(&adapter, &retained),
            Err(RawQuantumRefusal::H0Undelivered)
        );
    }

    #[test]
    fn joint_resource_original_open_preserves_lineage_across_raw_quanta() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xf106);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut start_drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut start_drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        // Exercise resource custody only at the actual original ingest
        // helper. No H0 watermark, grant, bootstrap or seal is fabricated.
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        assert_eq!(adapter.ledger.census(), 1);
        let mut end_drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let end = RawJointQuantum::collect_with_adapter(
            &mut end_drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let origin = end.ordinary[0]
            .joint_resource
            .as_ref()
            .expect("retained original BEGIN");
        assert!(origin.matches_producers(&retained));
        assert!(!end.resource_refused);
        adapter
            .ledger
            .charge_collected(retained.native_domain(), 1, 10, Some(origin))
            .unwrap();
        assert_eq!(adapter.ledger.census(), 1);
        assert_eq!(adapter.ledger.staged(), 1);
    }

    #[test]
    fn joint_resource_retained_return_accepts_abandon_but_not_end() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, abandon_bytes, begin_bytes, end_bytes_absent, function_id, ordinary_for,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
        // Run the never-both negative first: the repair must not authorize
        // native END after an already corroborated ordinary return.
        for abandon in [false, true] {
            let rows = publish_object_descriptors();
            let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
            let ordinary = ordinary_for(&begin, 0);
            let events = EventsDomain::test_standin(0xf107);
            let retained = producers(&events);
            let pool = SemanticResourcePool::default();
            let mut adapter = resource_adapter(&pool);
            let fault = SteadyFault(Cell::new(None));
            let pending = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::from([
                begin.to_vec(),
                crate::events::event_bytes(&ordinary).to_vec(),
            ])));
            let mut drain = EventDrain::over_domain(ArrivingRecords(pending.clone()), events);
            let start = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4,
                &fault,
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(!start.resource_refused);
            let reservation = start.invocations[0].reservation;
            // Actual decoded originals enter the existing resource seam;
            // this lower-level test mints no H0 admission, H3 or seal.
            assert_eq!(
                adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
                super::super::JournalDisposition::BeginAdmitted
            );
            assert_eq!(
                adapter.ingest_any_from_raw(start.ordered[1], None, false),
                super::super::JournalDisposition::ReturnObserved
            );
            drop(start);
            adapter.ledger.release_raw(&reservation);
            let before = adapter.ledger.roles_for_test();
            let original = adapter.open[&(1, 1)].begin;
            assert_eq!(before[..4], [0, 1, 0, 0]);
            let terminal = if abandon {
                let mut bytes = abandon_bytes(
                    1,
                    1,
                    JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
                    (ordinary.image.task_cookie, ordinary.image.exec_id),
                );
                bytes[48..52].copy_from_slice(&begin[104..108]);
                bytes.to_vec()
            } else {
                end_bytes_absent(&begin, 0, ENTRY_NS + 100).to_vec()
            };
            pending.borrow_mut().push_back(terminal);
            let terminal = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4,
                &fault,
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(terminal.matches_producers(&retained));
            assert_eq!(adapter.ledger.roles_for_test(), before, "no new membership");
            assert_eq!(adapter.open[&(1, 1)].begin.bytes(), original.bytes());
            assert_eq!(
                terminal.resource_refused, !abandon,
                "only the genuine retained ABANDON continuation preserves resource custody"
            );
            if abandon {
                assert_eq!(terminal.invocations.len(), 1);
                assert!(!terminal.invocations[0].owns_raw);
                assert!(
                    adapter
                        .ledger
                        .matches_reservation(&terminal.invocations[0].reservation)
                );
                assert_eq!(
                    adapter.ingest_any_from_raw(terminal.ordered[0], None, false),
                    super::super::JournalDisposition::AbandonStaged
                );
                assert_eq!(adapter.open[&(1, 1)].begin.bytes(), original.bytes());
                assert_eq!(adapter.ledger.roles_for_test(), before);
            } else {
                assert!(terminal.invocations.is_empty());
                assert!(terminal.ordinary[0].joint_resource.is_none());
                assert_eq!(
                    adapter.ingest_any_from_raw(terminal.ordered[0], None, false),
                    super::super::JournalDisposition::Contradiction(
                        super::super::JournalContradiction::CallAndEnd
                    )
                );
                assert!(
                    adapter.open.is_empty(),
                    "the existing contradiction taints/removes its invalid START"
                );
                assert_eq!(adapter.ledger.roles_for_test()[..4], [0, 0, 0, 0]);
            }
        }
    }

    #[test]
    fn joint_native_first_begin_idle_then_end_keeps_one_reserved_quantum() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let queue = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::from([
            begin.to_vec()
        ])));
        let events = EventsDomain::test_standin(38);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ArrivingRecords(queue.clone()), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect(&mut drain, &rows, 4_096, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            })
            .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(quantum.ordered.len(), 1);
        assert_eq!(quantum.pending_h0_records(), 0);
        for _ in 0..16 {
            let idle = quantum
                .continue_collect(&mut drain, &rows, 1_024, &fault, &retained)
                .unwrap();
            assert_eq!(idle.attempted, 0);
            assert_eq!(quantum.ordered.len(), 1);
            assert_eq!(pool.snapshot().charged_bytes, charged);
        }
        // No provider timer exists in this collector. Empty ticks do not
        // manufacture an END, expiry or new raw reservation.
        queue.borrow_mut().push_back(end.to_vec());
        let returned = quantum
            .continue_collect(&mut drain, &rows, 1_024, &fault, &retained)
            .unwrap();
        assert_eq!(returned.attempted, 1);
        assert_eq!(quantum.ordered.len(), 2);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(quantum.pending_h0_records(), 1);
        assert_eq!(
            quantum.ordinary[0].base.event.event_type,
            p11scope_ebpf_common::event_type::CALL
        );
        assert_eq!(quantum.audit.ingested, 2);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_1024_owners_do_not_fill_4096_custody_at_work_boundary() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begins: Vec<_> = (1..=1_024)
            .map(|thread| begin_bytes(thread, 1, function_id("C_Sign"), 0))
            .collect();
        let records = begins.iter().map(|begin| begin.to_vec()).chain(
            begins
                .iter()
                .map(|begin| end_bytes_absent(begin, 0, ENTRY_NS + 100).to_vec()),
        );
        let events = EventsDomain::test_standin(39);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 2_048), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect(&mut drain, &rows, 4_096, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            })
            .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(quantum.ordered.len(), 1_024);
        assert_eq!(quantum.pending_h0_records(), 0);
        assert_eq!(drain.source().remaining(), 1_024);
        let poll = quantum
            .continue_collect(&mut drain, &rows, 1_024, &fault, &retained)
            .unwrap();
        assert_eq!(poll.attempted, 1_024);
        assert_eq!(quantum.ordered.len(), 2_048);
        assert_eq!(quantum.pending_h0_records(), 1_024);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            (1_024..2_048).collect::<Vec<_>>()
        );
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(quantum.audit.ingested, 2_048);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_malformed_attempts_exhaust_capacity_without_extra_poll() {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(40);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(vec![vec![0xff; 3]; 1_027], 1_025),
            events,
        );
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect(&mut drain, &rows, 1_025, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            })
            .unwrap();
        assert_eq!(quantum.audit.malformed_delta, 1_024);
        assert_eq!(quantum.ordered.len(), 0);
        let poll = quantum
            .continue_collect(&mut drain, &rows, 1_024, &fault, &retained)
            .unwrap();
        assert_eq!(poll.attempted, 1);
        assert_eq!(drain.source().remaining(), 2);
        assert_eq!(quantum.audit.malformed_delta, 1_025);
        assert_eq!(quantum.pending_h0_records(), 0);
        assert!(matches!(
            quantum.continue_collect(&mut drain, &rows, 1_024, &fault, &retained),
            Err(RawQuantumRefusal::Capacity)
        ));
        assert_eq!(drain.source().remaining(), 2);
    }

    #[test]
    fn joint_native_first_later_healthy_read_cannot_erase_interpoll_failure() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(41);
        let retained = producers(&events);
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([begin.to_vec()], 1), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect(&mut drain, &rows, 4_096, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            })
            .unwrap();
        let original = (quantum.audit.fault_before, quantum.audit.fault_after);
        let charged = pool.snapshot().charged_bytes;
        fault.0.set(Some(FaultReadError::Unreadable));
        assert!(matches!(
            quantum.continue_collect(&mut drain, &rows, 1_024, &fault, &retained),
            Err(RawQuantumRefusal::Fault(FaultReadError::Unreadable))
        ));
        fault.0.set(None);
        assert_eq!(
            quantum
                .continue_collect(&mut drain, &rows, 1_024, &fault, &retained)
                .unwrap()
                .attempted,
            0
        );
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            original
        );
        let (records, failed) = quantum
            .take_h0_input(retained.native_domain(), 1_024)
            .unwrap();
        assert!(records.is_empty());
        assert!(
            failed,
            "lost interpolation evidence stays failed after later healthy reads"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_foreign_continuation_is_nonconsuming() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let events = EventsDomain::test_standin(42);
        let retained = producers(&events);
        let queue = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::new()));
        let mut drain = EventDrain::over_domain(ArrivingRecords(queue.clone()), events.clone());
        let fault = SteadyFault(Cell::new(None));
        let pool = SemanticResourcePool::default();
        let mut quantum =
            RawJointQuantum::collect(&mut drain, &rows, 4, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            })
            .unwrap();
        queue.borrow_mut().push_back(begin.to_vec());
        let stranger = producers(&events);
        assert_eq!(
            quantum.continue_collect(&mut drain, &rows, 1, &fault, &stranger),
            Err(RawQuantumRefusal::ForeignCapture)
        );
        let mut changed_rows = rows;
        changed_rows[0].guard ^= 1;
        assert_eq!(
            quantum.continue_collect(&mut drain, &changed_rows, 1, &fault, &retained),
            Err(RawQuantumRefusal::ForeignDescriptors)
        );
        let foreign_events = EventsDomain::test_standin(43);
        let mut foreign_drain =
            EventDrain::over_domain(ArrivingRecords(queue.clone()), foreign_events);
        assert_eq!(
            quantum.continue_collect(&mut foreign_drain, &rows, 1, &fault, &retained),
            Err(RawQuantumRefusal::ForeignDrain)
        );
        for work in [0, 1_025] {
            assert_eq!(
                quantum.continue_collect(&mut drain, &rows, work, &fault, &retained),
                Err(RawQuantumRefusal::InvalidLimit)
            );
        }
        assert_eq!(queue.borrow().len(), 1);
        assert_eq!(quantum.attempted, 0);
        assert_eq!(
            quantum
                .continue_collect(&mut drain, &rows, 1, &fault, &retained)
                .unwrap()
                .attempted,
            1
        );
        assert_eq!(quantum.ordered.len(), 1);
        assert!(queue.borrow().is_empty());
    }

    #[test]
    fn joint_native_first_changed_and_saturated_faults_stay_failed() {
        struct MutableFault(Cell<u64>);
        impl FaultEpoch for MutableFault {
            fn fault_epoch(&self) -> Result<u64, FaultReadError> {
                Ok(self.0.get())
            }
        }
        for saturated in [false, true] {
            let rows = publish_object_descriptors();
            let events = EventsDomain::test_standin(44);
            let retained = producers(&events);
            let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
            let fault = MutableFault(Cell::new(7));
            let pool = SemanticResourcePool::default();
            let mut quantum =
                RawJointQuantum::collect(&mut drain, &rows, 4, &fault, &retained, |bytes| {
                    pool.reserve(bytes)
                })
                .unwrap();
            fault.0.set(if saturated { u64::MAX } else { 8 });
            let changed = quantum.continue_collect(&mut drain, &rows, 1, &fault, &retained);
            if saturated {
                assert_eq!(
                    changed,
                    Err(RawQuantumRefusal::Fault(FaultReadError::Saturated))
                );
            } else {
                assert_eq!(changed.unwrap().attempted, 0);
                assert_eq!(quantum.audit.fault_after, 8);
            }
            fault.0.set(7);
            assert_eq!(
                quantum
                    .continue_collect(&mut drain, &rows, 1, &fault, &retained)
                    .unwrap()
                    .attempted,
                0
            );
            assert!(quantum.collection_failed());
            assert_eq!(quantum.audit.fault_before, 7);
            if saturated {
                assert_eq!(quantum.audit.fault_error, Some(FaultReadError::Saturated));
            }
        }
    }

    #[test]
    fn joint_native_first_counter_regression_saturation_and_discard_only_are_explicit() {
        struct CounterSource(std::rc::Rc<Cell<u64>>);
        impl RecordSource for CounterSource {
            fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
                None::<Vec<u8>>
            }
            fn discarded(&self) -> u64 {
                self.0.get()
            }
        }
        for (initial, later, expected_error, delta) in [
            (2, 2, false, 0),
            (2, 3, false, 1),
            (2, 1, true, 0),
            (u64::MAX, u64::MAX, true, 0),
            (0, u64::MAX, true, u64::MAX),
        ] {
            let rows = publish_object_descriptors();
            let events = EventsDomain::test_standin(45);
            let retained = producers(&events);
            let counter = std::rc::Rc::new(Cell::new(initial));
            let mut drain = EventDrain::over_domain(CounterSource(counter.clone()), events);
            let fault = SteadyFault(Cell::new(None));
            let pool = SemanticResourcePool::default();
            let mut quantum =
                RawJointQuantum::collect(&mut drain, &rows, 4, &fault, &retained, |bytes| {
                    pool.reserve(bytes)
                })
                .unwrap();
            counter.set(later);
            assert_eq!(
                quantum
                    .continue_collect(&mut drain, &rows, 1, &fault, &retained)
                    .unwrap()
                    .attempted,
                0
            );
            assert_eq!(
                quantum.audit.malformed_delta, 0,
                "an unprovable counter is not an invented malformed record"
            );
            assert_eq!(quantum.audit.discarded_delta, delta);
            assert_eq!(quantum.audit.counter_error, expected_error);
            let mut finalizer = crate::semantics_objects::journal::ScriptedH3Source::once(
                crate::semantics_objects::journal::H3DispositionEvidence::scripted_clean(1),
            );
            let receipt = crate::semantics_objects::journal::JournalAuditReceipt::collect(
                &quantum.audit,
                &mut finalizer,
                1,
            );
            let checked = receipt.check(None, 0, 1, &Ok(7));
            assert_eq!(
                checked,
                if expected_error {
                    Err(crate::semantics_objects::journal::JournalGap::CounterUnprovable)
                } else if delta != 0 {
                    Err(crate::semantics_objects::journal::JournalGap::Discarded)
                } else {
                    Ok(())
                }
            );
            counter.set(2);
            quantum
                .continue_collect(&mut drain, &rows, 1, &fault, &retained)
                .unwrap();
            assert_eq!(quantum.audit.counter_error, expected_error || later > 2);
            assert_eq!(quantum.audit.malformed_delta, 0);
        }
    }

    #[test]
    fn joint_raw_quantum_retains_original_dispatch_order_and_h0_records() {
        use crate::semantics_objects::journal::tests::{
            begin_bytes, end_bytes_absent, function_id, ordinary_for,
        };
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let mut ordinary = ordinary_for(&begin, 0);
        let end = end_bytes_absent(&begin, 0, ordinary.ts_ns);
        ordinary.event_type = p11scope_ebpf_common::event_type::FORK;
        let events = EventsDomain::test_standin(33);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(
                [
                    begin.to_vec(),
                    crate::events::event_bytes(&ordinary),
                    end.to_vec(),
                ],
                3,
            ),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let before = pool.snapshot().charged_bytes;
        let fault = FaultProbe(Cell::new(11));
        let quantum = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            3,
            &fault,
            &producers(&events),
            |bytes| pool.reserve(bytes),
        )
        .unwrap_or_else(|reason| panic!("original quantum must be retained: {reason:?}"));
        assert!(matches!(quantum.ordered[0], JournalIngestItem::Journal(_)));
        assert!(matches!(quantum.ordered[1], JournalIngestItem::Ordinary(_)));
        assert!(matches!(quantum.ordered[2], JournalIngestItem::Journal(_)));
        assert_eq!(quantum.ordinary.len(), 2);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(
            quantum.ordinary[0].base.event.event_type,
            p11scope_ebpf_common::event_type::FORK
        );
        assert_eq!(
            quantum.ordinary[1].base.event.event_type,
            p11scope_ebpf_common::event_type::CALL
        );
        assert_eq!(quantum.ordinary[0].base.event.ts_ns, ordinary.ts_ns);
        assert_eq!(quantum.ordinary[0].base.event.pid_tgid, ordinary.pid_tgid);
        assert_eq!(quantum.audit.ingested, 2);
        assert_eq!(quantum.audit.ordinary, 1);
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            (11, 12)
        );
        assert_eq!(quantum.audit.drain_domain, events.id());
        assert_eq!(quantum.audit.malformed_delta, 0);
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(
            pool.snapshot().charged_bytes,
            before + RawJointQuantum::storage_bytes(3)
        );
        drop(quantum);
        assert_eq!(pool.snapshot().charged_bytes, before);
    }

    #[test]
    fn joint_raw_quantum_shared_pool_refuses_before_poll_and_holds_exact_bound() {
        let bytes = RawJointQuantum::storage_bytes(1);
        for spare in [bytes - 1, bytes] {
            let pool = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH + spare);
            let events = EventsDomain::test_standin(34);
            let mut drain = EventDrain::over_domain(
                ScriptedRecords::events([Event::default(), Event::default()], 1),
                events.clone(),
            );
            let fault = FaultProbe(Cell::new(20));
            let outcome = RawJointQuantum::collect(
                &mut drain,
                &publish_object_descriptors(),
                1,
                &fault,
                &producers(&events),
                |requested| pool.reserve(requested),
            );
            if spare < bytes {
                assert!(matches!(outcome, Err(RawQuantumRefusal::Resource(_))));
                assert_eq!(drain.source().remaining(), 2);
                assert_eq!(fault.0.get(), 20, "refusal precedes even fault I/O");
            } else {
                let quantum = outcome.unwrap_or_else(|reason| panic!("N must fit: {reason:?}"));
                assert_eq!(quantum.ordinary.len(), 1);
                assert_eq!(drain.source().remaining(), 1);
                assert_eq!(
                    pool.snapshot().charged_bytes,
                    SEMANTIC_TRANSITION_SCRATCH + bytes
                );
                drop(quantum);
                assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
            }
        }
    }

    #[test]
    fn joint_raw_quantum_foreign_drain_refuses_without_reserve_or_poll() {
        let actual = EventsDomain::test_standin(35);
        let foreign = EventsDomain::test_standin(36);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::events([Event::default()], 1), actual);
        let fault = FaultProbe(Cell::new(30));
        let outcome = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            1,
            &fault,
            &producers(&foreign),
            |_| panic!("foreign raw custody cannot reserve"),
        );
        assert!(matches!(outcome, Err(RawQuantumRefusal::ForeignDrain)));
        assert_eq!(fault.0.get(), 30);
        assert_eq!(drain.source().remaining(), 1);
    }

    #[test]
    fn joint_raw_quantum_keeps_original_malformed_audit_without_repoll() {
        let events = EventsDomain::test_standin(37);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(
                [vec![0xff; 3], crate::events::event_bytes(&Event::default())],
                2,
            ),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let fault = FaultProbe(Cell::new(40));
        let quantum = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            2,
            &fault,
            &producers(&events),
            |bytes| pool.reserve(bytes),
        )
        .unwrap_or_else(|reason| {
            panic!("malformed prefix still retains consumed truth: {reason:?}")
        });
        assert_eq!(quantum.ordinary.len(), 1);
        assert_eq!(quantum.audit.malformed_delta, 1);
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            (40, 41)
        );
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(drain.malformed(), 1);
    }

    /// The owner's disjoint split lends the adapter and the model at
    /// once: the H9 delivery shape (a model call against the adapter's
    /// mutable ledger) compiles and accounts through the one ledger.
    /// Separate whole-owner borrows cannot express this pair.
    #[test]
    fn joint_capture_owner_parts_lends_disjoint_adapter_and_model() {
        use crate::kinds::function_id;
        use crate::semantics_objects::{
            CallKey, HandleInput, LostOutcome, MechanismEvidence, ObjectDomain, OriginFact,
            OutputEvidence, RefCut, SlotScope,
        };

        let pool = SemanticResourcePool::default();
        let mut owner = JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            pool.reserver(),
        );
        let (adapter, model) = owner.parts();
        let domain = ObjectDomain::reference(11, 12, 13, 14, 1);
        model
            .register_domain(domain)
            .expect("reference domain registers");
        let origin = OriginFact {
            domain,
            cut: RefCut::reference(1),
            key: CallKey::reference(1),
            entry_ns: 100,
            function: function_id("C_CreateObject").expect("known function"),
            session: HandleInput::Absent,
            inputs: [HandleInput::Absent, HandleInput::Absent],
            requested: [None, None],
            entry_mechanism: MechanismEvidence::NotCaptured,
            scope: SlotScope::Unknown,
            entry_output: OutputEvidence::NotCaptured,
            thread: 1,
        };
        let token = model
            .begin(origin, adapter.ledger_mut())
            .expect("begin admits against the owner's ledger");
        assert_eq!(
            adapter.ledger().census(),
            1,
            "the model charge lands in the owner's ledger"
        );
        assert!(
            adapter.ledger().charged_bytes() > 0,
            "admitted model storage is accounted"
        );
        // The lost-outcome bound releases the same pending call through
        // the same split borrow; the model and ledger stay consistent.
        let _ = model.outcome_lost(
            LostOutcome::Ticket(token, RefCut::reference(2)),
            adapter.ledger_mut(),
        );
        assert_eq!(adapter.ledger().census(), 0);
        assert_eq!(adapter.ledger().charged_bytes(), 0);
    }

    /// A populated owner's teardown keeps storage accounted until the
    /// storage itself is released, then refunds the pool exactly once.
    /// Field order (model before adapter) keeps the ledger alive across
    /// model teardown; the drop below pins the full refund.
    #[test]
    fn joint_capture_owner_populated_drop_refunds_pool_exactly_once() {
        use crate::kinds::function_id;
        use crate::semantics_objects::{
            CallKey, HandleInput, MechanismEvidence, ObjectDomain, OriginFact, OutputEvidence,
            RefCut, SlotScope,
        };

        let pool = SemanticResourcePool::default();
        let baseline = pool.snapshot().charged_bytes;
        let mut owner = JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            pool.reserver(),
        );
        {
            let (adapter, model) = owner.parts();
            let domain = ObjectDomain::reference(21, 22, 23, 24, 1);
            model
                .register_domain(domain)
                .expect("reference domain registers");
            let origin = OriginFact {
                domain,
                cut: RefCut::reference(1),
                key: CallKey::reference(1),
                entry_ns: 100,
                function: function_id("C_CreateObject").expect("known function"),
                session: HandleInput::Absent,
                inputs: [HandleInput::Absent, HandleInput::Absent],
                requested: [None, None],
                entry_mechanism: MechanismEvidence::NotCaptured,
                scope: SlotScope::Unknown,
                entry_output: OutputEvidence::NotCaptured,
                thread: 1,
            };
            model
                .begin(origin, adapter.ledger_mut())
                .expect("begin admits against the owner's ledger");
        }
        assert_eq!(
            owner.ledger().census(),
            1,
            "live model storage stays accounted before teardown"
        );
        assert!(
            owner.ledger().charged_bytes() > 0,
            "live model bytes stay charged before teardown"
        );
        assert!(
            pool.snapshot().charged_bytes > baseline,
            "the pool holds the owner's charges while it lives"
        );
        drop(owner);
        assert_eq!(
            pool.snapshot().charged_bytes,
            baseline,
            "teardown refunds every owner charge exactly once"
        );
    }
    #[test]
    fn raw_quantum_refusal_codes_name_every_variant() {
        use super::RawQuantumRefusal;
        use crate::events::EventsCutRefusal;
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        use crate::semantics_objects::journal::{BirthCutRefusal, FaultReadError, LedgerRefusal};
        let cases = [
            (RawQuantumRefusal::Capacity, "Capacity"),
            (RawQuantumRefusal::H0Active, "H0Active"),
            (RawQuantumRefusal::ForeignDescriptors, "ForeignDescriptors"),
            (RawQuantumRefusal::ForeignDrain, "ForeignDrain"),
            (RawQuantumRefusal::ForeignCapture, "ForeignCapture"),
            (RawQuantumRefusal::ForeignLedger, "ForeignLedger"),
            (RawQuantumRefusal::DrainUnbound, "DrainUnbound"),
            (RawQuantumRefusal::H0Undelivered, "H0Undelivered"),
            (RawQuantumRefusal::IdentityExhausted, "IdentityExhausted"),
            (RawQuantumRefusal::InvalidLimit, "InvalidLimit"),
            (
                RawQuantumRefusal::Resource(SemanticResourceRefusal {
                    limit_bytes: 0,
                    requested_bytes: 0,
                }),
                "Resource",
            ),
            (RawQuantumRefusal::Ledger(LedgerRefusal::Full), "Ledger"),
            (RawQuantumRefusal::Allocation, "Allocation"),
            (RawQuantumRefusal::Admission, "Admission"),
            (RawQuantumRefusal::StaleFrontier, "StaleFrontier"),
            (
                RawQuantumRefusal::DispositionMismatch,
                "DispositionMismatch",
            ),
            (RawQuantumRefusal::H3Undisposed, "H3Undisposed"),
            (RawQuantumRefusal::ClosureStale, "ClosureStale"),
            (RawQuantumRefusal::Stopped, "Stopped"),
            (RawQuantumRefusal::Cut(BirthCutRefusal::Gap), "Cut"),
            (
                RawQuantumRefusal::Cursor(EventsCutRefusal::Untracked),
                "Cursor",
            ),
            (
                RawQuantumRefusal::Fault(FaultReadError::Unreadable),
                "Fault",
            ),
        ];
        assert_eq!(cases.len(), 22);
        for (reason, code) in cases {
            assert_eq!(reason.code(), code);
        }
    }

    /// Collect one quantum over scripted records for the scheduling
    /// probes below. The probes read owned state only; the quantum
    /// never ingests or releases against the dropped setup ledger.
    fn collect_probe_quantum(records: Vec<Vec<u8>>) -> RawJointQuantum {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0x6e1);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let pending = std::rc::Rc::new(RefCell::new(
            records
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        ));
        let mut drain = EventDrain::over_domain(ArrivingRecords(pending), events);
        RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            64,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap()
    }

    /// The open-START probe counts an owned modeled BEGIN with no
    /// END; a terminal, poisoned, NO_END, unmodeled or absent BEGIN
    /// does not hold the quantum.
    #[test]
    fn joint_pregrant_open_start_probes_invocation_state() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;

        let open = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let quantum = collect_probe_quantum(vec![open.to_vec()]);
        assert!(quantum.has_open_affecting_start());

        let end = end_bytes_absent(&open, 0, ENTRY_NS + 100);
        let quantum = collect_probe_quantum(vec![open.to_vec(), end.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let quantum = collect_probe_quantum(vec![open.to_vec(), open.to_vec()]);
        assert!(quantum.invocations[0].poisoned);
        assert!(!quantum.has_open_affecting_start());

        let no_end = begin_bytes(1, 2, function_id("C_SignInit"), JOURNAL_BEGIN_NO_END);
        let quantum = collect_probe_quantum(vec![no_end.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let setup = begin_bytes(1, 3, function_id("C_GetFunctionList"), 0);
        let quantum = collect_probe_quantum(vec![setup.to_vec()]);
        assert!(!quantum.has_open_affecting_start());

        let quantum = collect_probe_quantum(vec![]);
        assert!(!quantum.has_open_affecting_start());
    }

    fn probe_slot(index: u32, semantics: SlotSemantics) -> crate::plan::Slot {
        crate::plan::Slot {
            index,
            descriptor_index: 0,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: u64::from(index) * 0x10,
            names: vec![format!("probe-{index}")],
            aliased: false,
            semantics,
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }
    }

    /// The count-only probe reads each H0 record's attach slot
    /// against the lane plan: all `COUNT_ONLY` holds, anything
    /// modeled, unresolvable or absent closes.
    #[test]
    fn joint_pregrant_count_only_probes_plan_semantics() {
        use crate::plan::AttachPlan;
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let modeled = crate::kinds::DESCRIPTORS[function_id("C_SignInit") as usize + 1];
        assert_ne!(modeled, SlotSemantics::COUNT_ONLY);
        let plan = AttachPlan::from_slots(vec![
            probe_slot(0, SlotSemantics::COUNT_ONLY),
            probe_slot(1, modeled),
        ]);
        let begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let pair = || vec![begin.to_vec(), end.to_vec()];

        let mut quantum = collect_probe_quantum(pair());
        assert_eq!(quantum.ordinary.len(), 1);
        let _ = quantum.ordinary.pop();
        assert!(!quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 0;
        assert!(quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 1;
        assert!(!quantum.h0_records_all_count_only(&plan));

        let mut quantum = collect_probe_quantum(pair());
        quantum.ordinary[0].base.event.slot = 99;
        assert!(!quantum.h0_records_all_count_only(&plan));

        let other = begin_bytes(2, 1, function_id("C_SignInit"), 0);
        let other_end = end_bytes_absent(&other, 0, ENTRY_NS + 100);
        let mut quantum = collect_probe_quantum(vec![
            begin.to_vec(),
            end.to_vec(),
            other.to_vec(),
            other_end.to_vec(),
        ]);
        assert_eq!(quantum.ordinary.len(), 2);
        quantum.ordinary[0].base.event.slot = 0;
        quantum.ordinary[1].base.event.slot = 0;
        assert!(quantum.h0_records_all_count_only(&plan));
        quantum.ordinary[1].base.event.slot = 1;
        assert!(!quantum.h0_records_all_count_only(&plan));
    }

    /// The BEGIN-table bound reads full-or-refused: room stays open,
    /// a filled table or any refused record closes the extension.
    #[test]
    fn joint_pregrant_begin_table_bound_probes_full_and_refused() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};

        let quantum = collect_probe_quantum(vec![]);
        assert!(!quantum.begin_table_full_or_refused());

        let one = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        let quantum = collect_probe_quantum(vec![one.to_vec()]);
        assert!(!quantum.begin_table_full_or_refused());

        let full: Vec<Vec<u8>> = (1..=64)
            .map(|thread| begin_bytes(thread, 1, function_id("C_SignInit"), 0).to_vec())
            .collect();
        let quantum = collect_probe_quantum(full);
        assert_eq!(quantum.invocations.len(), 64);
        assert!(quantum.begin_table_full_or_refused());

        let overflow: Vec<Vec<u8>> = (1..=65)
            .map(|thread| begin_bytes(thread, 1, function_id("C_SignInit"), 0).to_vec())
            .collect();
        let quantum = collect_probe_quantum(overflow);
        assert!(quantum.begin_table_full_or_refused());
    }

    fn ordinary_record(pid: u32, cookie: u64, exec: u64, slot: u32, ts: u64) -> DecodedEventRecord {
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

    /// The demand trigger lists each distinct (pid, image, slot) once,
    /// in first-seen order, with the earliest instant and the exact
    /// count: repeats fold to the minimum and add up, unticketed
    /// records prove no caller and are skipped, and another slot is
    /// another source.
    #[test]
    fn pending_call_sources_distinct_first_seen_skips_unticketed() {
        let mut quantum = collect_probe_quantum(vec![]);
        quantum.ordinary = vec![
            ordinary_record(50, 11, 1, 3, 200),
            ordinary_record(50, 11, 1, 3, 100),
            ordinary_record(51, 0, 0, 3, 50),
            ordinary_record(51, 12, 1, 3, 150),
            ordinary_record(50, 11, 1, 4, 120),
        ];
        assert_eq!(
            quantum.pending_call_sources(),
            vec![
                PendingCallSource {
                    pid: 50,
                    image: ImageIdentity {
                        task_cookie: 11,
                        exec_id: 1
                    },
                    slot: 3,
                    first_call_ns: 100,
                    calls: 2,
                },
                PendingCallSource {
                    pid: 51,
                    image: ImageIdentity {
                        task_cookie: 12,
                        exec_id: 1
                    },
                    slot: 3,
                    first_call_ns: 150,
                    calls: 1,
                },
                PendingCallSource {
                    pid: 50,
                    image: ImageIdentity {
                        task_cookie: 11,
                        exec_id: 1
                    },
                    slot: 4,
                    first_call_ns: 120,
                    calls: 1,
                },
            ]
        );
        assert!(
            collect_probe_quantum(vec![])
                .pending_call_sources()
                .is_empty()
        );
    }

    /// The demand trigger reads calls only: FORK and FORK_INTO_CGROUP
    /// records ride `ordinary` with slot 0 and ticketed images, and
    /// without the call filter each would intake as a demand source
    /// for slot 0. Mutation: drop the event-type check and the fork
    /// pids appear as sources.
    #[test]
    fn pending_call_sources_skips_non_call_records() {
        use p11scope_ebpf_common::event_type;
        fn forked(pid: u32, cookie: u64, kind: u32, ts: u64) -> crate::events::DecodedEventRecord {
            let mut record = ordinary_record(pid, cookie, 1, 0, ts);
            record.base.event.event_type = kind;
            record
        }
        let mut quantum = collect_probe_quantum(vec![]);
        quantum.ordinary = vec![
            forked(60, 21, event_type::FORK, 90),
            ordinary_record(50, 11, 1, 3, 100),
            forked(61, 22, event_type::FORK_INTO_CGROUP, 110),
            forked(50, 11, event_type::FORK, 120),
        ];
        assert_eq!(
            quantum.pending_call_sources(),
            vec![PendingCallSource {
                pid: 50,
                image: ImageIdentity {
                    task_cookie: 11,
                    exec_id: 1
                },
                slot: 3,
                first_call_ns: 100,
                calls: 1,
            }]
        );
    }

    /// Marks-report twin: a released-tainted disposition consumes
    /// its exact input without retaining an S1 subject, so it must
    /// report that it marked nothing — only the strict retained
    /// path commits a mark, so a marks counter fed by this report
    /// stays unchanged for released-tainted entries.
    #[test]
    fn released_tainted_disposition_reports_no_mark() {
        use crate::discovery::caller_registry::instance_input::{
            AdmittedInstanceCall, InstanceKey,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleKey};
        use crate::discovery::instances::InstanceId;
        use crate::semantics_edge::SemanticCall;
        use p11scope_ebpf_common::ImageIdentity;

        fn scripted_input(caller: CallerId) -> AdmittedInstanceCall {
            AdmittedInstanceCall::scripted(
                InstanceKey::scripted(
                    NativeDomainId::mint(),
                    ImageIdentity {
                        task_cookie: 101,
                        exec_id: 1,
                    },
                    InstanceId::from_raw(1),
                    ModuleKey::Physical {
                        dev_major: 1,
                        dev_minor: 2,
                        ino: 3,
                        sha256: None,
                    },
                ),
                caller,
                1,
                SemanticCall {
                    function: "C_Initialize".into(),
                    ..SemanticCall::default()
                },
            )
        }

        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let input = scripted_input(CallerId(7));
        let marked = S1OriginalDisposition {
            original: &input,
            adapter: &mut adapter,
            kind: S1OriginalKind::ReleasedTainted,
        }
        .consume_for(&input);
        assert_eq!(
            marked,
            Ok(false),
            "a released-tainted disposition reports that it marked nothing"
        );
        let other = scripted_input(CallerId(8));
        let refused = S1OriginalDisposition {
            original: &input,
            adapter: &mut adapter,
            kind: S1OriginalKind::ReleasedTainted,
        }
        .consume_for(&other);
        assert_eq!(
            refused,
            Err(RawQuantumRefusal::Admission),
            "the exact-input check still refuses a different admission"
        );
    }
}
