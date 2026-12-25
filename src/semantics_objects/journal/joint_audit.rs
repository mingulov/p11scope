//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One original ingested collection, immutable audit and bounded all-domain delivery.
#![cfg_attr(not(test), allow(dead_code))] // Ordinary Joint activation remains gated.

use super::joint_driver::{
    IngestedRaw, JointCaptureOwner, RawDisposeReason, RawDisposition, RawProvenance,
    RawQuantumIdentity, RawQuantumRefusal,
};
use super::seal_replay::{ReplayBounds, ReplayPreparation, SealBatchDelivery, SealReplayCursor};
use super::{
    BirthEvidenceSource, BootstrapReceipt, H3DispositionEvidence, H3FinalizerPort,
    H3VoidAcknowledgement, JournalGap, SealSuccess, SealedCall, SessionBirthEvidence,
    StagingLedger,
};
use super::{
    ConsumptionOrdinal, FaultEpoch, JournalAdapter, JournalAuditReceipt, SealFailure,
    SealFailureScope, SessionClosureGrant,
};
use crate::attach::{AttachedSemanticSet, SessionDrainProducers};
use crate::discovery::caller_registry::instance_input::JointFeedTarget;
use crate::discovery::engine::inventory_coordinator::semantics::{
    JointPublicationPorts, SemanticCallerBinding, SessionAuditInput, SessionDisposedAuditInput,
};
use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, ResourceLease};
use crate::semantics_key_use::{
    FailureApplyOutcome, FailureBatchProgress, FeedMode, SealBatchProgress, SealFailureDisposition,
    disposition_of,
};
use crate::semantics_objects::{
    CallKey, MAX_FIND_HANDLES, MAX_INPUT_HANDLES, MAX_RESULT_HANDLES, MAX_TEMPLATE_ATTRIBUTES,
};
use crate::semantics_objects::{ObjectDomain, ObjectEffect, ObjectSemantics};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;

#[path = "joint_audit/deliver.rs"]
mod deliver;
#[path = "joint_audit/delivery.rs"]
mod delivery;
#[path = "joint_audit/finish.rs"]
mod finish;
#[path = "joint_audit/intake.rs"]
mod intake;
#[path = "joint_audit/parking.rs"]
mod parking;
#[path = "joint_audit/probes.rs"]
mod probes;
#[path = "joint_audit/seal_step.rs"]
mod seal_step;
#[path = "joint_audit/targets.rs"]
mod targets;
pub(crate) use delivery::*;

/// No Clone or scalar constructor. The original provenance is moved intact;
/// collection-wide loss stays here for all actual consumers. Domain delivery
/// and acknowledgement borrow the canonical owner; ordinary Joint remains inactive.
pub(crate) struct IngestedJointQuantum {
    provenance: RawProvenance,
    ingress: FrameIngress,
    frontier: ConsumptionOrdinal,
    audit: JournalAuditReceipt,
    // Original bulk S1Only refusal and original audit result remain distinct.
    // Both buffers are precharged before the first taint/model mutation.
    raw_failure: Option<SealFailure>,
    // A carried ingest-break void's own original failure (its fenced
    // pre-break ends: uncertain session outcomes, retired objects,
    // voided bootstraps), in a slot of its own so any next frame,
    // ingested or disposed, takes it whatever the other two slots hold.
    void_failure: Option<SealFailure>,
    failure: Option<SealFailure>,
    // Diagnostic-only per-void dedup (scope round): the (fence, gap) of
    // each void failure already counted as ending a Joint feed, so one
    // void fanning out to many feeds counts once. Fixed-size and
    // inline: at most one entry per original slot plus the selected
    // failure, so four slots always suffice and no heap allocation
    // escapes the frame's prepaid storage. Instrumentation only.
    void_feed_ends_counted: [Option<(Option<u64>, JournalGap)>; 4],
    consumers: Vec<FrameConsumer>,
    bound: bool,
    cursor: usize,
    pending: usize,
    future: usize,
    active: Option<ActiveSeal>,
    /// Sliced park cursors (watchdog): resume index and parked total
    /// across ticks. Reset whenever frame progress moves consumers
    /// (advance or H3 requeue) and when a park run completes, so a
    /// stale cursor never skips a newly stuck consumer.
    park_cursor: usize,
    parked_total: usize,
    /// Production-seal scan work for this frame's frontier: the
    /// resumable paid scan while it runs, plus its final facts and
    /// prepaid decision credit once it finishes. Both survive same-frame
    /// retries under an identical input stamp; any change to any seal
    /// input drops them on next use. Its per-identity aggregates and
    /// disposal set are bounded by the staged tables
    /// ([`super::MAX_UNSETTLED_STAGED`] rows) and replace the same
    /// transient maps the synchronous seal passes built per attempt.
    seal_barrier: super::SealBarrierState,
    // Nested buffers always drop before their own reservation.
    failure_storage: Option<ResourceLease>,
    targets_storage: Option<ResourceLease>,
    // Every owned failure buffer drops before its retained storage is refunded.
    _storage: ResourceLease,
    // The carried ingest-break void's own prepaid lease (its raw failure).
    _void_storage: Option<ResourceLease>,
    // Deferred adapter rejections this frame's originals wait on: the
    // audit failure's and the carried raw refusal's per-row work (their
    // O(1) refusals already published). The frame drives them through
    // its service budget and fills each into its failure before any
    // seal or delivery reads it.
    audit_fill: Option<u64>,
    raw_fill: Option<u64>,
    // Bound while an original was still filling: some consumers carry a
    // provisional all-key classification that the exact scope must
    // reconcile before any seal or delivery reads a consumer.
    provisional: bool,
    // A seal outcome whose failure waits on its own deferred rejection
    // (a seal-time audit void or key doom), with its prepaid storage.
    parked: Option<ParkedSeal>,
}

/// One selected seal's outcome held until its deferred rejection fills.
struct ParkedSeal {
    consumer: usize,
    /// The rejection still filling, or `None` once filled.
    ticket: Option<u64>,
    outcome: Result<SealSuccess, SealFailure>,
    storage: ResourceLease,
    bytes: usize,
}

pub(crate) type AuditAcquisition = Result<IngestedJointQuantum, (IngestedRaw, RawQuantumRefusal)>;
pub(crate) type DisposedAuditAcquisition =
    Result<IngestedJointQuantum, (RawDisposition, RawQuantumRefusal)>;

#[derive(Clone, Copy)]
enum FrameIngress {
    Ingested,
    Disposed(RawDisposeReason),
}

fn allocation_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            OWNED_ALLOCATION_PADDING
        })
}

fn one_failure_bound(adapter: &JournalAdapter, model: &ObjectSemantics) -> Option<usize> {
    let keys = adapter.domains.key_states().len();
    let (objects, sessions) = model.audit_loss_record_counts();
    // Collection failure only retires each live view/session once. The
    // abandonment pass and void pass can each add one unheld-domain gap per
    // key. Vec growth requests at most twice the required population (minimum
    // four for ObjectEffect); reserve that capacity before any audit mutation.
    let effects = objects
        .checked_add(sessions)?
        .checked_add(keys.checked_mul(2)?)?;
    let effect_capacity = if effects == 0 {
        0
    } else {
        effects.checked_mul(2)?.max(4)
    };
    allocation_bytes::<ObjectDomain>(keys)?
        .checked_add(allocation_bytes::<ObjectEffect>(effect_capacity)?)
}

fn storage_bound(adapter: &JournalAdapter, model: &ObjectSemantics) -> Option<usize> {
    let one = one_failure_bound(adapter, model)?;
    size_of::<IngestedJointQuantum>()
        .checked_add(one.checked_mul(if adapter.has_s1only_subjects() { 2 } else { 1 })?)
}

pub(super) fn raw_disposition_storage_bound(
    adapter: &JournalAdapter,
    model: &ObjectSemantics,
) -> Option<usize> {
    // The first negative mutation pays for its eventual same-owner frame
    // and BOTH original failures. The lease moves with that owner; quiet
    // disposal cannot strand progress behind a second full reservation.
    size_of::<super::joint_driver::RawDisposition>()
        .checked_add(size_of::<IngestedJointQuantum>())?
        .checked_add(one_failure_bound(adapter, model)?.checked_mul(2)?)
}

/// Only the selected frame supplies this exact typed target and original
/// coordinator binding. The source selects no ordinal and owns no extra queue.
pub(crate) trait JointBirthEvidenceSource {
    fn take_for(
        &mut self,
        target: &JointFeedTarget,
        binding: &SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal>;

    /// Whether the reads of this pass have used up its time: the frame goes
    /// on with the next pass.
    fn read_pass_over(&self) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuantumSealProgress {
    LocalPending,
    AwaitFutureInput,
    DeliveryReady,
    Complete,
}

/// Diagnostic-only deliver-side telemetry: active-seal delivery
/// outcomes with progress sums plus entry snapshots that separate
/// budget starvation (zero at entry) from a stale seal (effects
/// already exhausted at entry), with the failure-path record
/// (visits, cleared/progress/retried/stuck, last delivered gap)
/// and the early/other-arm count. Counts and one frozen label
/// only; disclosed beside the stop line while stage timings are
/// requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeliverDiagnosis {
    pub(crate) complete: u64,
    pub(crate) yielded: u64,
    pub(crate) held: u64,
    pub(crate) replayed: u64,
    pub(crate) disposed: u64,
    pub(crate) entry_zero: u64,
    pub(crate) entry_exhausted: u64,
    pub(crate) f_visits: u64,
    pub(crate) f_cleared: u64,
    pub(crate) f_progress: u64,
    pub(crate) f_retried: u64,
    pub(crate) f_stuck: u64,
    pub(crate) f_last_gap: &'static str,
    pub(crate) d_other: u64,
}

impl Default for DeliverDiagnosis {
    fn default() -> Self {
        Self {
            complete: 0,
            yielded: 0,
            held: 0,
            replayed: 0,
            disposed: 0,
            entry_zero: 0,
            entry_exhausted: 0,
            f_visits: 0,
            f_cleared: 0,
            f_progress: 0,
            f_retried: 0,
            f_stuck: 0,
            f_last_gap: "none",
            d_other: 0,
        }
    }
}

impl DeliverDiagnosis {
    /// One failure-path visit delivering this gap.
    pub(crate) fn note_failure_visit(&mut self, gap: JournalGap) {
        self.f_visits = self.f_visits.saturating_add(1);
        self.f_last_gap = gap.label();
    }

    /// The visit cleared the active (negative delivered, degraded,
    /// or fell back).
    pub(crate) fn note_failure_cleared(&mut self) {
        self.f_cleared = self.f_cleared.saturating_add(1);
    }

    /// The visit advanced a pending visit without clearing the active.
    pub(crate) fn note_failure_progress(&mut self) {
        self.f_progress = self.f_progress.saturating_add(1);
    }

    /// The visit refunded its spend for a same-span retry.
    pub(crate) fn note_failure_retried(&mut self) {
        self.f_retried = self.f_retried.saturating_add(1);
    }

    /// The visit kept the active with no advance (held, a no-spend
    /// yield, or a completeness hold that did not qualify). A yield
    /// that spent budget counts progress, not stuck.
    pub(crate) fn note_failure_stuck(&mut self) {
        self.f_stuck = self.f_stuck.saturating_add(1);
    }

    /// A deliver visit that reached neither the positive arm nor the
    /// failure path (early returns, disposed-negative service, or a
    /// pending-H3 visit charge).
    pub(crate) fn note_other(&mut self) {
        self.d_other = self.d_other.saturating_add(1);
    }

    pub(crate) fn record(
        &mut self,
        outcome: &crate::semantics_key_use::SealBatchProgress,
        entry_zero: bool,
        entry_exhausted: bool,
    ) {
        use crate::semantics_key_use::SealBatchProgress;
        if entry_zero {
            self.entry_zero = self.entry_zero.saturating_add(1);
        }
        if entry_exhausted {
            self.entry_exhausted = self.entry_exhausted.saturating_add(1);
        }
        match outcome {
            SealBatchProgress::Complete { replayed, disposed }
            | SealBatchProgress::Ended {
                replayed, disposed, ..
            } => {
                self.complete = self.complete.saturating_add(1);
                self.replayed = self.replayed.saturating_add(*replayed as u64);
                self.disposed = self.disposed.saturating_add(*disposed as u64);
            }
            SealBatchProgress::Yielded { replayed, disposed } => {
                self.yielded = self.yielded.saturating_add(1);
                self.replayed = self.replayed.saturating_add(*replayed as u64);
                self.disposed = self.disposed.saturating_add(*disposed as u64);
            }
            SealBatchProgress::Held => {
                self.held = self.held.saturating_add(1);
            }
        }
    }

    /// Fold one service-slice-local record into the run total.
    pub(crate) fn absorb(&mut self, other: &Self) {
        self.complete = self.complete.saturating_add(other.complete);
        self.yielded = self.yielded.saturating_add(other.yielded);
        self.held = self.held.saturating_add(other.held);
        self.replayed = self.replayed.saturating_add(other.replayed);
        self.disposed = self.disposed.saturating_add(other.disposed);
        self.entry_zero = self.entry_zero.saturating_add(other.entry_zero);
        self.entry_exhausted = self.entry_exhausted.saturating_add(other.entry_exhausted);
        self.f_visits = self.f_visits.saturating_add(other.f_visits);
        self.f_cleared = self.f_cleared.saturating_add(other.f_cleared);
        self.f_progress = self.f_progress.saturating_add(other.f_progress);
        self.f_retried = self.f_retried.saturating_add(other.f_retried);
        self.f_stuck = self.f_stuck.saturating_add(other.f_stuck);
        if other.f_visits != 0 {
            self.f_last_gap = other.f_last_gap;
        }
        self.d_other = self.d_other.saturating_add(other.d_other);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConsumerState {
    Pending,
    // Retained selected history may receive negatives, never a positive seal.
    NegativeOnly,
    Future,
    Delivered,
    LossDelivered,
}
/// Gap subject for a proof-destroying fallback close that fenced its
/// key and created the successor at the close's frontier.
pub(crate) const FALLBACK_FENCED_SUBJECT: &str = "joint fallback fence";

/// Whether one completed failure delivery is a proof-destroying
/// fallback close (ruling R10): a fallback (never a loss close, whose
/// void already fences its key and records no backoff) that ended a
/// segment which can never resume. A resumable fallback keeps the key
/// unfenced, so its rebirth at the fence resumes past the loss.
fn fallback_close_destroys_proof(applied: &FailureApplyOutcome, gap: JournalGap) -> bool {
    matches!(applied, FailureApplyOutcome::FellBack { .. })
        && !crate::semantics_key_use::segment_resumable_after(gap)
}

/// Gap subject for a seal whose birth-evidence take was refused
/// because the capture ended for good (stopped at Finish, spent
/// authority, failed coverage): the consumer fell back at once with
/// counted loss instead of retrying against a capture that can never
/// answer (round 13 ruling 1, the stop-time seal stall).
pub(crate) const CAPTURE_ENDED_SUBJECT: &str = "joint seal capture ended";

/// Reason text of one capture-ended gap: the final refusal and the
/// exact count of calls the fallback replayed or disposed.
pub(crate) fn capture_ended_reason(
    refusal: crate::attach::BirthObservationRefusal,
    units: usize,
) -> String {
    format!(
        "the capture ended before the seal could take its birth evidence ({refusal:?}); fell back with counted loss ({units} calls)"
    )
}

/// Gap subject for stop-loss the stopped capture could not attribute
/// to one consumer (B2: several keys bound to the image, or a BEGIN
/// past the frame frontier): caller-less, counted per image, never
/// under a consumer.
pub(crate) const STOP_LOSS_UNATTRIBUTED_SUBJECT: &str = "joint seal stop-loss unattributed";

/// Reason text of one unattributed stop-loss gap: the stopping
/// refusal, the image the lost calls share, and their exact count.
pub(crate) fn stop_loss_unattributed_reason(
    refusal: crate::attach::BirthObservationRefusal,
    image: (u64, u64),
    units: usize,
) -> String {
    format!(
        "the stopped capture could not attribute these calls to one consumer ({refusal:?}); image cookie {} exec {} counted loss ({units} calls)",
        image.0, image.1,
    )
}

/// Gap subject for a parked stuck consumer's forced-fallback
/// degrade: the watchdog parked the consumer past its retry stall
/// with counted loss instead of tripping the lane.
pub(crate) const PARKED_CONSUMER_SUBJECT: &str = "joint stuck consumer parked";

/// Outcome of one bounded park scan.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ParkProgress {
    /// The scan completed: total newly parked.
    Done(usize),
    /// Budget exhausted mid-scan: call again to resume.
    Yielded,
}

/// Reads of one process that may run out of time before the frame goes on
/// without its key details. The other consumers are served in between.
const MAX_CUT_TAKES: u8 = 8;

struct FrameConsumer {
    target: JointFeedTarget,
    state: ConsumerState,
    failure: FailureReplayCursor,
    /// Consecutive delivery visits that made no progress (retried or
    /// held): reset on any advance or charged visit. The watchdog
    /// parks consumers still streaked when the frame bound fires.
    stuck_streak: u32,
    /// Parked by the watchdog: the next delivery degrades this
    /// consumer with a forced fallback instead of retrying, so the
    /// cursor advances past it. Cleared on advance.
    parked: bool,
    /// The last failure gap that streaked this consumer, for the
    /// park gap's named cause.
    last_stuck_gap: Option<super::JournalGap>,
    /// Reads of this process for its seal that ran out of time. Never taken
    /// back: at the bound the consumer is parked, whatever moved in between.
    cut_takes: u8,
    /// This target's feed mode, for reconciling a provisional state.
    mode: FeedMode,
    /// Classified Pending only by a still-filling original's all-key
    /// bound (no exact failure named it yet): reconciled once the
    /// fills finish, with its binding checked if it stays positive.
    provisional: bool,
}
struct ActiveSeal {
    consumer: usize,
    outcome: Result<SealSuccess, SealFailure>,
    replay: SealReplayCursor,
    _storage: ResourceLease,
}

/// Scalar completion metadata, not a receipt or replay/seal authority.
pub(crate) struct DisposedJointQuantum {
    identity: RawQuantumIdentity,
    frontier: ConsumptionOrdinal,
}
impl DisposedJointQuantum {
    pub(crate) fn identity(&self) -> RawQuantumIdentity {
        self.identity
    }
    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }
}

#[cfg(test)]
#[path = "joint_audit/tests.rs"]
pub(crate) mod tests;
