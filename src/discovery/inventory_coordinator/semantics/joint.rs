//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One original semantic handoff, before any Joint feed is activated.
#![cfg_attr(not(test), allow(dead_code))]

use super::*;
use crate::attach::SessionDrainProducers;
use crate::discovery::caller_registry::instance_input::PlainS1Cause;
use crate::discovery::caller_registry::{CallerRegistry, RegistryGap};
use crate::inventory_semantics::{JointCommitIo, JointContinuationView, RetainedJointBirths};
use crate::semantics_objects::journal::joint_audit::{
    DeliverDiagnosis, DisposedJointQuantum, IngestedJointQuantum, JointBirthEvidenceSource,
    QuantumSealProgress,
};
use crate::semantics_objects::journal::joint_driver::{
    IngestedRaw, JointCaptureOwner, RawJointQuantum, RawQuantumIdentity, RawQuantumRefusal,
};
use crate::semantics_objects::journal::{
    AttestationRefusal, JournalAdapter, JournalDomainProof, PredecessorRetireOutcome,
};
use crate::semantics_objects::journal::{FaultEpoch, FaultReadError};

/// Stack-only borrows of the same original service inputs. Erasing the I/O
/// leaf here keeps the ordinary and Joint callers on commit_batch_inner.
pub(in crate::discovery::engine::inventory_coordinator) struct JointCommitInput<'a> {
    continuation: JointContinuationInput<'a>,
    producers: &'a SessionDrainProducers,
    frame: &'a mut Option<IngestedJointQuantum>,
    births: &'a mut dyn JointBirthEvidenceSource,
    fault: &'a dyn FaultEpoch,
    remaining: &'a mut usize,
    finish: Option<FinishCommitOutput<'a>>,
}

/// Diagnostic-only joint-seal telemetry: attempts by progress kind
/// plus refusal count and the latest refusal label, with the
/// deliver-side record folded in per service slice. Counts and one
/// frozen label only; disclosed beside the stop line while stage
/// timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SealDiagnosis {
    pub(crate) attempts: u64,
    pub(crate) local_pending: u64,
    pub(crate) await_future_input: u64,
    pub(crate) delivery_ready: u64,
    pub(crate) complete: u64,
    pub(crate) refused: u64,
    pub(crate) last_refusal: &'static str,
    pub(crate) deliver: DeliverDiagnosis,
}

impl Default for SealDiagnosis {
    fn default() -> Self {
        Self {
            attempts: 0,
            local_pending: 0,
            await_future_input: 0,
            delivery_ready: 0,
            complete: 0,
            refused: 0,
            last_refusal: "none",
            deliver: DeliverDiagnosis::default(),
        }
    }
}

impl SealDiagnosis {
    pub(crate) fn record(&mut self, outcome: &Result<QuantumSealProgress, RawQuantumRefusal>) {
        self.attempts = self.attempts.saturating_add(1);
        match outcome {
            Ok(QuantumSealProgress::LocalPending) => {
                self.local_pending = self.local_pending.saturating_add(1);
            }
            Ok(QuantumSealProgress::AwaitFutureInput) => {
                self.await_future_input = self.await_future_input.saturating_add(1);
            }
            Ok(QuantumSealProgress::DeliveryReady) => {
                self.delivery_ready = self.delivery_ready.saturating_add(1);
            }
            Ok(QuantumSealProgress::Complete) => {
                self.complete = self.complete.saturating_add(1);
            }
            Err(refusal) => {
                self.refused = self.refused.saturating_add(1);
                self.last_refusal = refusal.code();
            }
        }
    }
}

struct FinishCommitOutput<'a> {
    disposed: &'a mut Option<DisposedJointQuantum>,
    completed: &'a mut Option<CompletedJointFinish>,
}

/// The only constructor is the actual matching final publication receiver,
/// after its original disposal check and before Copy receipt conversion.
pub(crate) struct CompletedJointFinish {
    association: crate::semantics_objects::journal::joint_driver::CollectedFinishAssociation,
}

impl CompletedJointFinish {
    pub(crate) fn matches_capture(
        &self,
        capture: &crate::semantic_capture::SemanticCapture,
        producers: &SessionDrainProducers,
    ) -> bool {
        self.association.matches_capture(capture, producers)
    }
}

enum JointContinuationInput<'a> {
    Scoped(JointContinuationView<'a>),
    // Old fixtures retain a whole-owner RefCell. Borrow its actual view only
    // during pending checks, never across their separate birth callback.
    #[cfg(test)]
    Legacy(&'a AttestedSemanticLane),
}

impl JointContinuationInput<'_> {
    fn matches_producers(&self, producers: &SessionDrainProducers) -> bool {
        match self {
            Self::Scoped(view) => view.matches_producers(producers),
            #[cfg(test)]
            Self::Legacy(lane) => {
                lane.domain() == producers.native_domain() && lane.is_live() && !lane.is_finished()
            }
        }
    }

    fn with_view<R>(&self, inspect: impl FnOnce(&JointContinuationView<'_>) -> R) -> Option<R> {
        match self {
            Self::Scoped(view) => Some(inspect(view)),
            #[cfg(test)]
            Self::Legacy(lane) => lane.with_joint_continuation(inspect),
        }
    }
}

struct BorrowedBirths<'a>(&'a mut dyn JointBirthEvidenceSource);
impl JointBirthEvidenceSource for BorrowedBirths<'_> {
    fn take_for(
        &mut self,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        binding: &SemanticCallerBinding,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        self.0.take_for(target, binding)
    }
}

struct BorrowedFault<'a>(&'a dyn FaultEpoch);
impl FaultEpoch for BorrowedFault<'_> {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        self.0.fault_epoch()
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Finish physical preparation and its actual H0 cut while the original
    /// batch is still Collected. No admission, claim or frame audit exists yet.
    pub(crate) fn prepare_joint_publication(
        &mut self,
        engine_changed: bool,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        producers: &SessionDrainProducers,
    ) -> Result<()> {
        self.prepare_joint_publication_with_acquisition(engine_changed, lane, raw, producers, None)
    }

    /// `prepare_joint_publication` with the pass's image-acquisition
    /// handle threaded to the physical preparation inside it: the
    /// running Joint machine prepares scoped owners through the
    /// same handle as the plain path. Finish preparation passes
    /// `None` (the run is ending; the standing disclosure names it).
    pub(crate) fn prepare_joint_publication_with_acquisition(
        &mut self,
        engine_changed: bool,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        producers: &SessionDrainProducers,
        acquisition: Option<
            &mut dyn crate::discovery::engine::inventory::image_guard::ImageAcquisition,
        >,
    ) -> Result<()> {
        raw.validate_preparation(self.joint_capture.adapter(), producers)
            .map_err(|reason| anyhow::anyhow!("Joint preparation original refused: {reason:?}"))?;
        if lane.domain() != producers.native_domain() || !lane.is_live() || lane.is_finished() {
            bail!("Joint preparation must retain its actual live lane");
        }
        lane.validate_collected_preparation(raw)
            .map_err(|reason| anyhow::anyhow!("Joint preparation H0 owner refused: {reason:?}"))?;
        if self.publication_pending() {
            self.registry.validate_joint_preparation(raw)?;
            if self.joint_publication.is_none() {
                bail!("Joint preparation has no original completion context");
            }
            return self.registry.freeze_joint_physical_prefix(raw);
        }
        if !self
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.permits_joint_preparation(producers))
        {
            bail!(
                "Joint preparation requires the original collected semantic batch and no untaken H3"
            );
        }
        let storage = self
            .registry
            .reserve_semantic_storage(std::mem::size_of::<PendingJointPublication>())
            .map_err(|reason| anyhow::anyhow!("Joint completion storage refused: {reason:?}"))?;
        self.registry
            .begin_joint_publication(raw, &self.joint_capture, producers)?;
        let completion =
            match self.prepare_physical_publication(engine_changed, Some(lane), acquisition) {
                Ok(completion) => completion,
                Err(reason) => {
                    self.registry.cancel_unapplied_joint_publication();
                    return Err(reason);
                }
            };
        self.observe_pending_h0_images();
        let cut_barrier = self.finalize_physical_tail(lane, Some(raw));
        self.joint_publication = Some(PendingJointPublication {
            completion,
            cut_barrier,
            finish: None,
            _storage: storage,
        });
        // Retain the actual completion before a fallible boundary check; an
        // attempted preparation must never drop/repeat its cgroup context.
        self.registry.freeze_joint_physical_prefix(raw)
    }

    #[cfg(test)]
    pub(crate) fn commit_joint_batch(
        &mut self,
        lane: &mut AttestedSemanticLane,
        producers: &SessionDrainProducers,
        frame: &mut Option<IngestedJointQuantum>,
        births: &mut impl JointBirthEvidenceSource,
        fault: &impl FaultEpoch,
        remaining: &mut usize,
    ) -> Result<JointCommitProgress> {
        self.commit_batch_inner(
            false, // Its original engine tail already finished in preparation.
            None,
            Some(JointCommitInput {
                continuation: JointContinuationInput::Legacy(lane),
                producers,
                frame,
                births,
                fault,
                remaining,
                finish: None,
            }),
            None,
        )
    }

    /// The live branch receives only disjoint immutable H0 custody and the
    /// same Session's scope-bound native readers, never the whole lane.
    pub(crate) fn commit_joint_batch_with_io(
        &mut self,
        io: JointCommitIo<'_>,
        producers: &SessionDrainProducers,
        frame: &mut Option<IngestedJointQuantum>,
        remaining: &mut usize,
    ) -> Result<JointCommitProgress> {
        let (continuation, births, fault) = io.into_parts();
        self.commit_batch_inner(
            false,
            None,
            Some(JointCommitInput {
                continuation: JointContinuationInput::Scoped(continuation),
                producers,
                frame,
                births,
                fault,
                remaining,
                finish: None,
            }),
            None,
        )
    }

    pub(crate) fn commit_joint_finish_batch_with_io(
        &mut self,
        io: JointCommitIo<'_>,
        producers: &SessionDrainProducers,
        frame: &mut Option<IngestedJointQuantum>,
        disposed: &mut Option<DisposedJointQuantum>,
        completed: &mut Option<CompletedJointFinish>,
        remaining: &mut usize,
    ) -> Result<JointCommitProgress> {
        let (continuation, births, fault) = io.into_parts();
        self.commit_batch_inner(
            false,
            None,
            Some(JointCommitInput {
                continuation: JointContinuationInput::Scoped(continuation),
                producers,
                frame,
                births,
                fault,
                remaining,
                finish: Some(FinishCommitOutput {
                    disposed,
                    completed,
                }),
            }),
            None,
        )
    }

    pub(crate) fn collected_stop_candidate(&self) -> bool {
        matches!(self.semantic_finalizer.as_ref().and_then(|state| state.pending_semantic.as_ref()),
            Some(PendingSemanticBatch::Collected(batch)) if batch.permits_collected_stop())
    }

    pub(crate) fn reserve_collected_stop_union(
        &mut self,
        raw: &RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        self.registry
            .validate_joint_preparation(raw)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let Some(PendingSemanticBatch::Collected(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Err(SemanticRefusal::Unavailable);
        };
        batch.reserve_collected_stop_union()
    }

    pub(crate) fn merge_collected_stop_report(
        &mut self,
        raw: &mut RawJointQuantum,
        report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), SemanticRefusal> {
        self.registry
            .validate_joint_preparation(raw)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if !raw.matches_final_stop_report(report)
            || self
                .joint_publication
                .as_ref()
                .is_none_or(|pending| pending.finish.is_some())
        {
            return Err(SemanticRefusal::Unavailable);
        }
        let Some(PendingSemanticBatch::Collected(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Err(SemanticRefusal::Unavailable);
        };
        batch.merge_collected_stop(report)?;
        // The stop union lands after staging already drained this
        // batch's quadrant: drain the appended quadrant into the
        // ledger now, or the stop disclosures strand in the staged
        // batch and the union shed never reaches the one cumulative
        // counter.
        let (disclosures, continued, joined, carried) = batch.take_reload_disclosures();
        let take_shed = batch.take_refresh_shed();
        let take_stale = batch.take_refresh_stale();
        let domain = batch.domain();
        self.drain_reload_disclosures_into_ledger(domain, disclosures, continued, joined, carried);
        self.record_take_refresh_shed(take_shed, take_stale);
        // The checked private Raw stamp is moved only after the original union
        // accepted all output. It cannot be supplied from receipt scalars.
        // The unchanged private stamp was checked above. Moving its Option
        // introduces no fallible step after the report union moved.
        let association = raw.take_finish_association();
        self.joint_publication
            .as_mut()
            .expect("validated completion context")
            .finish = association;
        Ok(())
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn commit_joint_publication_inner(
        &mut self,
        input: JointCommitInput<'_>,
    ) -> Result<JointCommitProgress> {
        let JointCommitInput {
            continuation,
            producers,
            frame,
            births,
            fault,
            remaining,
            mut finish,
        } = input;
        if self
            .joint_publication
            .as_ref()
            .is_some_and(|pending| pending.finish.is_some())
            != finish.is_some()
        {
            bail!("the original Finish association requires its owning receiver");
        }
        if let Some(output) = finish.as_mut() {
            if output.completed.is_some() {
                bail!("a completed Finish owner cannot be overwritten");
            }
            if output.disposed.is_some() {
                return self.complete_joint_publication(
                    &mut *output.disposed,
                    Some(&mut *output.completed),
                    producers,
                );
            }
        }
        let original = frame
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Joint publication requires its original frame"))?;
        if self.joint_publication.is_none() || !self.registry.publication_pending() {
            bail!("Joint physical preparation must precede admissions and the original audit");
        }
        if !continuation.matches_producers(producers) {
            bail!("Joint publication must retain its original live lane");
        }
        // Every mismatch/refusal precedes engine/cgroup/finalizer/observer
        // work, including a retry with an equal-shaped foreign allocation.
        self.registry
            .validate_joint_publication(original, &self.joint_capture, producers)?;
        self.joint_frame_ports(producers)
            .map_err(|reason| anyhow::anyhow!("Joint publication ports refused: {reason:?}"))?;
        self.registry
            .bind_joint_publication_frame(original, &self.joint_capture, producers)?;
        if !self.registry.joint_publication_applied() {
            self.publish_registry(Some((
                frame.as_ref().expect("retained original frame"),
                producers,
            )))?;
        }
        if !self.registry.joint_publication_targets_bound() {
            let mut ports = self
                .joint_frame_ports(producers)
                .map_err(|reason| anyhow::anyhow!("Joint target ports refused: {reason:?}"))?;
            frame
                .as_mut()
                .expect("retained original frame")
                .bind_targets(&ports)
                .map_err(|reason| anyhow::anyhow!("Joint targets refused: {reason:?}"))?;
            // The private marker avoids repeating snapshot allocation. It
            // grants no permission: every seal/delivery rechecks the frame.
            ports.split().0.mark_joint_publication_targets_bound();
        }
        if let Some(disposed) = self.finish_joint_frame_if_ready(frame, producers, &continuation)? {
            return self.complete_joint_output(disposed, finish.as_mut(), producers);
        }
        let mut births = BorrowedBirths(births);
        let fault = BorrowedFault(fault);
        while *remaining != 0 {
            let before = *remaining;
            // Seal and delivery take separate port scopes (ports are
            // re-created per scope elsewhere too) so the seal outcome
            // records its diagnostic before any refusal propagates.
            // The credited entries fund each call's barrier scan from
            // its own 64-unit slice (INV-2 credit) while every step
            // (advance, effect, visit) draws from this shared action
            // pool exactly as before per-row metering; an unfinished
            // scan resumes on the next call's slice.
            let outcome = {
                let mut ports = self
                    .joint_frame_ports(producers)
                    .map_err(|reason| anyhow::anyhow!("Joint service ports refused: {reason:?}"))?;
                let held = frame.as_mut().expect("same original service frame");
                held.seal_next_credited(&mut ports, &mut births, &fault, remaining)
            };
            self.seal_diagnosis.record(&outcome);
            outcome.map_err(|reason| anyhow::anyhow!("Joint seal refused: {reason:?}"))?;
            {
                let mut ports = self
                    .joint_frame_ports(producers)
                    .map_err(|reason| anyhow::anyhow!("Joint service ports refused: {reason:?}"))?;
                let held = frame.as_mut().expect("same original service frame");
                // Stack-local: the ports borrow the coordinator while the
                // slice records, so the run total folds in after they drop.
                let mut deliver = DeliverDiagnosis::default();
                held.deliver_next_credited(&mut ports, remaining, &mut deliver)
                    .map_err(|reason| anyhow::anyhow!("Joint delivery refused: {reason:?}"))?;
                self.seal_diagnosis.deliver.absorb(&deliver);
            }
            if let Some(disposed) =
                self.finish_joint_frame_if_ready(frame, producers, &continuation)?
            {
                return self.complete_joint_output(disposed, finish.as_mut(), producers);
            }
            if *remaining == before {
                break; // Same-frontier retry or real future-input dependency.
            }
        }
        Ok(JointCommitProgress::Pending)
    }

    // Refusal closures return the original move-only frame without allocating
    // while its charged buffers and pending H3 ownership are still retained.
    #[allow(clippy::result_large_err)]
    fn finish_joint_frame_if_ready(
        &mut self,
        frame: &mut Option<IngestedJointQuantum>,
        producers: &SessionDrainProducers,
        continuation: &JointContinuationInput<'_>,
    ) -> Result<Option<DisposedJointQuantum>> {
        let mut ports = self
            .joint_frame_ports(producers)
            .map_err(|reason| anyhow::anyhow!("Joint completion ports refused: {reason:?}"))?;
        let held = frame
            .take()
            .expect("same original frame until actual finish");
        let result = match held.finish_frame(&mut ports) {
            Ok(disposed) => return Ok(Some(disposed)),
            Err((held, RawQuantumRefusal::H3Undisposed)) => {
                let mut original = Some(held);
                continuation
                    .with_view(|view| {
                        let mut held = original.take().expect("one original pending frame");
                        match held.defer_pending_h3_with_view(&mut ports, view) {
                            Ok(
                                QuantumSealProgress::AwaitFutureInput
                                | QuantumSealProgress::Complete,
                            ) => held.finish_pending_h3_with_view(&mut ports, view),
                            Ok(_) => Err((held, RawQuantumRefusal::H3Undisposed)),
                            Err(reason) => Err((held, reason)),
                        }
                    })
                    .unwrap_or_else(|| {
                        Err((
                            original.expect("an unavailable view preserves the same frame"),
                            RawQuantumRefusal::H3Undisposed,
                        ))
                    })
            }
            Err(other) => Err(other),
        };
        match result {
            Ok(disposed) => Ok(Some(disposed)),
            Err((
                held,
                RawQuantumRefusal::DispositionMismatch | RawQuantumRefusal::H3Undisposed,
            )) => {
                *frame = Some(held);
                Ok(None)
            }
            Err((held, reason)) => {
                *frame = Some(held);
                bail!("Joint completion refused: {reason:?}");
            }
        }
    }

    fn complete_joint_output(
        &mut self,
        disposed: DisposedJointQuantum,
        finish: Option<&mut FinishCommitOutput<'_>>,
        producers: &SessionDrainProducers,
    ) -> Result<JointCommitProgress> {
        if let Some(output) = finish {
            *output.disposed = Some(disposed);
            self.complete_joint_publication(
                &mut *output.disposed,
                Some(&mut *output.completed),
                producers,
            )
        } else {
            self.complete_joint_publication(&mut Some(disposed), None, producers)
        }
    }

    fn complete_joint_publication(
        &mut self,
        disposed: &mut Option<DisposedJointQuantum>,
        completed: Option<&mut Option<CompletedJointFinish>>,
        producers: &SessionDrainProducers,
    ) -> Result<JointCommitProgress> {
        // Scope round: disclose this completion's audit voids as
        // counted sub-cause gaps. The commit's apply already ran, so
        // the gaps ride the next apply (or the terminal commits at
        // stop); the drain is idempotent across retries (see it).
        self.disclose_audit_void_gaps();
        let original = disposed
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing actual disposal"))?;
        let pending = self
            .joint_publication
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing original completion"))?;
        if let Some(association) = &pending.finish {
            if completed.is_none()
                || !association.matches_disposed(original, &self.joint_capture, producers)
            {
                bail!("final publication refused a foreign Finish disposal");
            }
            #[cfg(test)]
            if self.refuse_joint_finish_publication_once {
                self.refuse_joint_finish_publication_once = false;
                bail!("the actual final publication receiver refused once");
            }
        } else if completed.is_some() {
            bail!("no original Stop association");
        }
        let applied = self
            .registry
            .finish_joint_publication(&mut self.joint_capture, original)?;
        let pending = self
            .joint_publication
            .take()
            .expect("original completion context");
        let authorization = pending
            .finish
            .map(|association| CompletedJointFinish { association });
        let receipt = self.finish_publication_context(pending.completion, applied);
        if let Some(output) = completed {
            *output = authorization;
        }
        // The disposed scalar metadata needs no Drop; take only clears
        // the slot (clippy drop_non_drop).
        let _ = disposed.take();
        drop(pending._storage); // Original collection/events have moved or finished first.
        Ok(JointCommitProgress::Published(receipt))
    }
}

pub(crate) type PreparedClaim = (u64, Result<JournalDomainProof, AttestationRefusal>);

/// Completion counters plus the transiently refused births the
/// machine may re-offer; the registry retains every actual grant.
/// A birth with no re-offer (or an exhausted one) remains S1 at its
/// original registration, though an instance registered untouched by
/// its sighting may still select Joint on its first call's birth.
pub(crate) struct PreparedBirthDisposition {
    pub(crate) installed: usize,
    pub(crate) reoffers: Vec<BirthReoffer>,
    /// This pass's window accounting, filled by every Ok exit
    /// (the compiler enforces it: no exit compiles without
    /// stating its accounting). The wrapper observes `Some`
    /// exactly once at its single accounting point; `None` is
    /// not a pass (the already-decided repeat only — pinned).
    pub(crate) pass: Option<BirthsPassAccounting>,
}

/// One Births pass's loss-window accounting: the domain the
/// sweep attributes to, installs, refused offers, and their
/// cause tokens. Built by the Ok exits, observed once by the
/// wrapper — never inside preparation.
pub(crate) struct BirthsPassAccounting {
    pub(crate) domain: NativeDomainId,
    pub(crate) installed: usize,
    pub(crate) refused: usize,
    pub(crate) causes: Vec<String>,
}

/// One birth refused only for transient capacity, named for a
/// bounded re-offer: the machine evicts the key's router
/// observation so a fresh instance (a distinct registration)
/// can carry a new birth. `reason` is the original refusal,
/// disclosed as final only if the re-offer cannot run.
/// `transient_pressure` (fix2) marks re-offers born of
/// resource/capacity/storage exhaustion (or the same transient
/// skew): those never mint or retire a uses-quorum successor — a
/// healthy key under pressure must survive, never euthanize.
/// Only stuck-proof re-offers (predecessor-first, admission
/// retries) may mint, and only past a dead or fenced-doomed key.
pub(crate) struct BirthReoffer {
    pub(crate) caller: Option<CallerId>,
    pub(crate) image: p11scope_ebpf_common::ImageIdentity,
    pub(crate) file: u32,
    pub(crate) reason: String,
    pub(crate) transient_pressure: bool,
}

/// Births-tail leaf units per Births step: executed re-offers
/// (each with its partition walks), cleared journal keys, re-armed
/// router rows and the unarmed-retry disclosure together (see
/// `InventoryCoordinator::run_births_tail`). The same stride as the
/// tick and reseed drains.
pub(crate) const BIRTHS_TAIL_UNITS_PER_PASS: usize = 64;

/// Largest re-offer the Births tail executes, in leaf units: a
/// fresh pass always has this many for re-offers (one unit stays
/// with the unarmed-retry disclosure, one with a waiting reseed),
/// so a waiting re-offer at most this costly always runs on the
/// next pass. A costlier one (a key mapped more than 30 times at
/// file offset zero) could never fit a pass: it lands its refusal
/// final, counted and named.
pub(crate) const BIRTH_REOFFER_MAX_UNITS: usize = BIRTHS_TAIL_UNITS_PER_PASS - 2;

/// Leaf units one birth re-offer spends: one for the re-offer row
/// (its queue entry and the constant probes that decide it), one
/// per current partition for the walk that names its routers (the
/// registry probes and quorum mints each router decides with), and
/// one per partition for the eviction that records their loss.
/// `partitions` is the key's current partition count (length
/// metadata, read unpaid); a shell lane walks nothing.
pub(crate) fn birth_reoffer_units(partitions: usize) -> usize {
    partitions.saturating_mul(2).saturating_add(1)
}

/// One Births tail pass's typed accounting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BirthsTailPass {
    /// Leaf units spent (at most [`BIRTHS_TAIL_UNITS_PER_PASS`]).
    pub(crate) units: usize,
    /// Re-offers executed (or landed final on a shell lane).
    pub(crate) reoffers: usize,
    /// Re-offers refused at the pending cap (landed final).
    pub(crate) reoffers_refused_full: usize,
    /// Re-offers too costly to ever fit a pass (more than
    /// [`BIRTH_REOFFER_MAX_UNITS`]): landed final, one unit each.
    pub(crate) reoffers_refused_oversized: usize,
    /// Birth-retry arms the router left unarmed at its cap, disclosed
    /// this pass (one unit per disclosure, whatever the count).
    pub(crate) unarmed_disclosed: u64,
    /// Journal keys whose bootstrap cuts cleared.
    pub(crate) cleared: usize,
    /// Router rows re-armed.
    pub(crate) rearm_rows: usize,
    /// Of those, keys holding an armed retry afterwards.
    pub(crate) rearmed: usize,
    /// Reseed images finished this pass.
    pub(crate) images_done: usize,
    /// Images whose clear finished and whose re-arm was attempted
    /// this pass, in order (each once). The push precedes the open:
    /// an attempt that opens nothing (no capture, no observed row,
    /// a retired image) is listed too and ends its work at once.
    pub(crate) rearm_started: Vec<p11scope_ebpf_common::ImageIdentity>,
    /// Re-offers still waiting after the pass.
    pub(crate) reoffers_waiting: usize,
    /// Reseed work items still waiting after the pass.
    pub(crate) reseed_waiting: usize,
}

/// Declined deferred-birth re-offers per (image, file) key before the
/// refusal is final-capped: a protected feed that declines this often
/// never recovers on re-arm retries (the joint wedge), so the lane
/// evicts it like a stranded row when eviction is structurally safe.
/// Small: each decline is already a named gap, and the eviction
/// budget still caps the splits; transient pressure (a blip or two)
/// drains long before the cap.
pub(crate) const MAX_BIRTH_DECLINES_PER_KEY: u32 = 3;

/// Loss-passes per window row (r17): while Births passes refuse
/// offers without installing, a fresh typed row lands every this
/// many passes (plus a flush row when the outage ends), so every
/// unattributed stretch is covered by timestamped KEY-vocabulary
/// rows inside the oracle's ±45 s window — never coalesced repeats
/// alone. 60: half the 120 s a sign may wait.
pub(crate) const LOSS_WINDOW_ROW_EVERY: u32 = 60;

/// One emitted loss-window row: sequence, covered passes, refused
/// offers, and the frozen reason (cause tokens + window ordinal +
/// flow count, never coalesced).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JointLossWindowRow {
    pub(crate) reason: String,
}

/// Consecutive-pass loss-window tracker (r17): accumulates a Births
/// outage (passes refusing offers with zero installs) and emits a
/// fresh typed row every [`LOSS_WINDOW_ROW_EVERY`] loss-passes plus
/// a flush row when the outage ends (an install or a clean pass).
/// Cause tokens reuse the oracle's loss vocabulary honestly (only
/// causes that actually blocked); windows with none read `untyped`.
#[derive(Debug, Default)]
pub(crate) struct JointLossWindow {
    passes: u32,
    refused: u64,
    predecessor: bool,
    capacity: bool,
    tainted: bool,
    fenced: bool,
    unresumable: bool,
    backoff: bool,
    other: bool,
    seq: u64,
}

impl JointLossWindow {
    /// Observe one Births pass: `installed` installs, `refused`
    /// refused offers with their reason strings. Returns a row when
    /// the cadence fires or an outage flushes, else `None`.
    /// Stop-time flush: row any pending outage exactly once, then
    /// reset, so a trailing outage is named at stop instead of
    /// dropped with the run. Idempotent: a repeat finds no passes
    /// and rows nothing.
    pub(crate) fn flush(&mut self) -> Option<JointLossWindowRow> {
        let row = self.flush_row();
        self.reset();
        row
    }

    /// Test-only read of the pending outage (passes, refused).
    #[cfg(test)]
    pub(crate) fn pending_for_test(&self) -> (u32, u64) {
        (self.passes, self.refused)
    }

    pub(crate) fn observe(
        &mut self,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) -> Option<JointLossWindowRow> {
        if refused == 0 {
            let row = self.flush_row();
            self.reset();
            return row;
        }
        if installed > 0 {
            let row = self.flush_row();
            self.reset();
            self.accumulate(refused, causes);
            return row;
        }
        self.accumulate(refused, causes);
        if self.passes.is_multiple_of(LOSS_WINDOW_ROW_EVERY) {
            let row = self.flush_row();
            self.reset();
            return row;
        }
        None
    }

    fn accumulate(&mut self, refused: usize, causes: &[String]) {
        self.passes = self.passes.saturating_add(1);
        self.refused = self.refused.saturating_add(refused as u64);
        for cause in causes {
            if cause.contains("predecessor") {
                self.predecessor = true;
            } else if is_capacity_cause(cause) {
                self.capacity = true;
            } else if cause.contains("Tainted") {
                self.tainted = true;
            } else if cause.contains("fallback_fenced") {
                self.fenced = true;
            } else if cause.contains("unresumable") {
                self.unresumable = true;
            } else if cause.contains("backoff") {
                self.backoff = true;
            } else {
                self.other = true;
            }
        }
    }

    fn flush_row(&mut self) -> Option<JointLossWindowRow> {
        if self.passes == 0 {
            return None;
        }
        let mut tokens = Vec::new();
        if self.predecessor {
            tokens.push("predecessor");
        }
        if self.capacity {
            tokens.push("Capacity");
        }
        if self.tainted {
            tokens.push("Tainted");
        }
        if self.fenced {
            tokens.push("fallback_fenced");
        }
        if self.unresumable {
            tokens.push("unresumable");
        }
        if self.backoff {
            tokens.push("backoff");
        }
        if self.other {
            tokens.push("other");
        }
        if tokens.is_empty() {
            tokens.push("untyped");
        }
        self.seq = self.seq.saturating_add(1);
        Some(JointLossWindowRow {
            reason: format!(
                "joint_window_loss_{} w={} n={}",
                tokens.join("_"),
                self.seq,
                self.refused
            ),
        })
    }

    fn reset(&mut self) {
        self.passes = 0;
        self.refused = 0;
        self.predecessor = false;
        self.capacity = false;
        self.tainted = false;
        self.fenced = false;
        self.unresumable = false;
        self.backoff = false;
        self.other = false;
    }
}

/// Whether a refusal reason names capacity-class pressure: the
/// `Capacity` token plus the lowercase `capacity` spellings
/// (`semantic_resource_capacity`, `joint_birth_association_capacity`)
/// and `Storage` (the registration/install Storage arm, the same
/// transient family as `Registration(Capacity)`). Exhaustion
/// spellings (`KeysExhausted`, `ClaimsExhausted`) stay `other`:
/// exhaustion vocabulary is future work (spark F2), not this fix.
fn is_capacity_cause(cause: &str) -> bool {
    cause.contains("Capacity") || cause.contains("capacity") || cause.contains("Storage")
}

type BirthImageRouter = ((u64, u64), u64);

struct BirthAssociation {
    image_router: BirthImageRouter,
    quantum: RawQuantumIdentity,
    current: usize,
    entry: Option<usize>,
    matched_sibling: bool,
    // Only the group's first link holds its finite refusal. Publish it
    // after the registration plan releases the original staging index.
    refusal: Option<(Option<CallerId>, BirthRefusal)>,
    // The deferred re-offer for a re-offered refusal, captured while
    // its receipt still sits at `current`.
    deferred: Option<DeferredBirth>,
}

/// A refresh stash can deliver older H0 receipts beside a new tick.
/// Validate ambiguity at the exact raw origin, then keep at most one
/// admissible origin per image/router. This indexes already-checked
/// admissions; it neither claims their proof nor creates custody.
fn associate_birth_origins(
    association: &mut [BirthAssociation],
    inputs: impl Iterator<Item = (usize, BirthImageRouter, RawQuantumIdentity)>,
) -> Result<(), RawQuantumRefusal> {
    let key = |link: &BirthAssociation| (link.image_router, link.quantum);
    association.sort_unstable_by_key(key);
    if association
        .windows(2)
        .any(|pair| key(&pair[0]) == key(&pair[1]))
    {
        return Err(RawQuantumRefusal::Admission);
    }
    for (at, image_router, origin) in inputs {
        if let Ok(index) = association.binary_search_by_key(&(image_router, origin), key) {
            association[index].entry.get_or_insert(at);
        }
    }
    let mut rest = association;
    while let Some(first) = rest.first() {
        let span = rest
            .iter()
            .take_while(|link| link.image_router == first.image_router)
            .count();
        let (same, tail) = rest.split_at_mut(span);
        let matches = same.iter().filter(|link| link.entry.is_some()).count();
        // A repeated key needs exactly one admissible original. No
        // match cannot authorize several independent birth re-offers.
        if span > 1 && matches != 1 {
            return Err(RawQuantumRefusal::Admission);
        }
        if matches == 1 {
            for link in same.iter_mut().filter(|link| link.entry.is_none()) {
                link.matched_sibling = true;
            }
        }
        rest = tail;
    }
    Ok(())
}

fn may_reoffer_unmatched_receipt(links: &[BirthAssociation]) -> bool {
    !links.iter().any(|link| link.matched_sibling)
}

#[cfg(test)]
mod birth_origin_association_tests {
    use super::*;

    const IMAGE_ROUTER: BirthImageRouter = ((7, 3), 9);

    fn receipt(index: usize, quantum: u64) -> BirthAssociation {
        BirthAssociation {
            image_router: IMAGE_ROUTER,
            quantum: RawQuantumIdentity::scripted(quantum),
            current: index,
            entry: None,
            matched_sibling: false,
            refusal: None,
            deferred: None,
        }
    }

    #[test]
    fn retained_birth_uses_only_its_exact_original_in_a_mixed_tick() {
        let mut receipts = [receipt(0, 8), receipt(1, 7)];
        associate_birth_origins(
            &mut receipts,
            [
                (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (1, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (2, ((7, 4), 9), RawQuantumIdentity::scripted(8)),
                (3, IMAGE_ROUTER, RawQuantumIdentity::scripted(9)),
            ]
            .into_iter(),
        )
        .expect("one exact origin must not be vetoed by unmatched receipts");
        assert_eq!((receipts[0].current, receipts[0].entry), (1, Some(0)));
        assert_eq!((receipts[1].current, receipts[1].entry), (0, None));
        assert!(!receipts[0].matched_sibling);
        assert!(
            receipts[1].matched_sibling,
            "an unmatched sibling cannot evict the uniquely matched feed"
        );
    }

    #[test]
    fn a_stale_partition_sibling_cannot_reoffer_the_whole_receipt() {
        let other_router = ((7, 3), 12);
        let fixture = || {
            let mut other = receipt(0, 8);
            other.image_router = other_router;
            [receipt(0, 8), other, receipt(1, 7)]
        };
        let mut receipts = fixture();
        associate_birth_origins(
            &mut receipts,
            [(0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7))].into_iter(),
        )
        .expect("one exact origin");
        assert_eq!((receipts[1].current, receipts[2].current), (0, 0));
        assert!(receipts[1].matched_sibling);
        assert!(!receipts[2].matched_sibling);
        assert!(!may_reoffer_unmatched_receipt(&receipts[1..]));

        // The genuinely matched different router still has its own
        // candidate: only an unmatched receipt consults the retry guard.
        let mut receipts = fixture();
        associate_birth_origins(
            &mut receipts,
            [
                (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                (1, other_router, RawQuantumIdentity::scripted(8)),
            ]
            .into_iter(),
        )
        .expect("distinct routers retain their own exact origin");
        assert_eq!(receipts[2].entry, Some(1));
    }

    #[test]
    fn repeated_unmatched_origins_do_not_open_two_reoffers() {
        let mut receipts = [receipt(0, 7), receipt(1, 8)];
        assert!(matches!(
            associate_birth_origins(&mut receipts, std::iter::empty()),
            Err(RawQuantumRefusal::Admission)
        ));
        let mut single = [receipt(0, 7)];
        associate_birth_origins(&mut single, std::iter::empty())
            .expect("preserve the existing single no-admission retry");
        assert!(!single[0].matched_sibling);
    }

    #[test]
    fn exact_duplicates_or_two_admissible_origins_are_not_birth_authority() {
        for quanta in [[7, 7], [7, 8]] {
            let mut receipts = [receipt(0, quanta[0]), receipt(1, quanta[1])];
            assert!(matches!(
                associate_birth_origins(
                    &mut receipts,
                    [
                        (0, IMAGE_ROUTER, RawQuantumIdentity::scripted(7)),
                        (1, IMAGE_ROUTER, RawQuantumIdentity::scripted(8))
                    ]
                    .into_iter(),
                ),
                Err(RawQuantumRefusal::Admission)
            ));
        }
    }
}

/// One deferred birth re-offer: the (image, file) re-offer key plus
/// whether it stems from transient resource/capacity/storage
/// pressure (fix2: pressure re-offers never mint or retire a
/// uses-quorum successor; only stuck-proof re-offers may).
struct DeferredBirth {
    image: p11scope_ebpf_common::ImageIdentity,
    file: u32,
    transient_pressure: bool,
}

/// Diagnostic-only birth funnel: every sighting offer dropped at a
/// gate that names no per-birth gap, by gate, plus the retained-birth
/// reservation arms and re-offer outcomes beside their gaps. Offers
/// formed minus births installed must equal [`Self::total_silent_drops`]
/// plus terminal birth-gap recordings plus pending re-offers (deferred
/// gaps are transient delay notices, counted through their re-offer);
/// anything else is silent loss. Saturating; instrumentation only,
/// never authority.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct JointBirthFunnel {
    /// Unlinked-lane births barred with the one lane disclosure.
    pub(crate) unlinked: u64,
    /// Batch-wide preparation refusals, by gate.
    pub(crate) prepare_owner: u64,
    pub(crate) prepare_cursor: u64,
    pub(crate) prepare_entry: u64,
    pub(crate) prepare_capacity_count: u64,
    pub(crate) prepare_capacity_bytes: u64,
    pub(crate) prepare_duplicate: u64,
    /// Prepared births disposed to S1, by disposing cause.
    pub(crate) skip_no_grant: u64,
    pub(crate) skip_empty: u64,
    pub(crate) abandoned_prepared: u64,
    pub(crate) storage_refused: u64,
    pub(crate) s1_finalize: u64,
    /// Collected batches dropped before preparation, by gate.
    pub(crate) dropped_ended_domain: u64,
    pub(crate) dropped_foreign_session: u64,
    pub(crate) dropped_backpressure: u64,
    pub(crate) dropped_no_lane: u64,
    pub(crate) dropped_abandoned: u64,
    /// Prepared batches finished with undecided, unaccounted births.
    /// Always zero: any nonzero is a funnel bug, never production loss.
    pub(crate) undecided_at_finish: u64,
    /// Retained-birth reservation arms, beside their Resource gaps.
    pub(crate) resource: BirthReserveArms,
    /// Deferred re-offer outcomes, beside their gaps.
    pub(crate) reoffer_armed: u64,
    pub(crate) reoffer_exhausted: u64,
    pub(crate) reoffer_declined: u64,
    /// Re-offers past the attempt cap (TTL-exhausted): stale proof or
    /// persistent pressure, stopped with a fresh typed row each.
    pub(crate) reoffer_ttl_exhausted: u64,
    /// Re-offers too costly to fit a Births pass, landed final beside
    /// their named gap.
    pub(crate) reoffer_oversized: u64,
    /// Birth-retry arms left unarmed at the router's retry cap,
    /// disclosed beside one deferred gap row whose repeats count them.
    pub(crate) retry_unarmed_at_cap: u64,
    /// Of those, reseed re-arm rows the tail walked but could not arm
    /// (the tail's own shortfall: rows walked minus rows armed).
    pub(crate) rearm_unarmed: u64,
}

impl JointBirthFunnel {
    /// Silent drops: every bucket whose offers carry no per-birth
    /// gap. The reservation arms and re-offer outcomes ride beside
    /// their gaps and stay out of the equation.
    pub(crate) fn total_silent_drops(&self) -> u64 {
        self.unlinked
            .saturating_add(self.prepare_owner)
            .saturating_add(self.prepare_cursor)
            .saturating_add(self.prepare_entry)
            .saturating_add(self.prepare_capacity_count)
            .saturating_add(self.prepare_capacity_bytes)
            .saturating_add(self.prepare_duplicate)
            .saturating_add(self.skip_no_grant)
            .saturating_add(self.skip_empty)
            .saturating_add(self.abandoned_prepared)
            .saturating_add(self.storage_refused)
            .saturating_add(self.s1_finalize)
            .saturating_add(self.dropped_ended_domain)
            .saturating_add(self.dropped_foreign_session)
            .saturating_add(self.dropped_backpressure)
            .saturating_add(self.dropped_no_lane)
            .saturating_add(self.dropped_abandoned)
            .saturating_add(self.undecided_at_finish)
    }
}

/// Diagnostic-only retained-birth reservation arms: ledger
/// exhaustion (no room for the receipt's bytes) vs table growth (no
/// room for the next witness capacity). Beside the Resource gap.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BirthReserveArms {
    pub(crate) ledger: u64,
    pub(crate) table: u64,
}

/// Why one prepared batch's births disposed to S1 without a birth
/// decision: the machine skipped births (no grantable admission, or
/// an empty disposition), the hold abandoned the batch, retention
/// storage refused, or the S1 finalizer drained the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BirthDisposeCause {
    SkippedNoGrant,
    SkippedEmpty,
    Abandoned,
    StorageRefused,
    S1Finalize,
}

/// Count one prepared batch's birth-bearing receipts at a batch-wide
/// refusal into its funnel bucket, marking the batch accounted so the
/// hold's abandon recounts nothing.
fn note_prepare_birth_drop(batch: &mut PreparedSemanticBatch, bucket: &mut u64) {
    let drops = crate::semantic_capture::count_birth_receipts(batch.current_receipts());
    batch.birth_funnel_accounted = true;
    *bucket = bucket.saturating_add(drops);
}

/// A birth-bearing receipt with no admission entry refuses
/// `NoAdmission`; sighting retries additionally defer for re-offer
/// (a fresh instance re-attempts the birth; the re-offer path is
/// bounded per key) instead of silently stranding the wait.
fn retry_without_admission_deferral(
    birth_retry: bool,
    image: p11scope_ebpf_common::ImageIdentity,
    file_slot: u32,
) -> Option<DeferredBirth> {
    // A receipt-asked retry without admission: stuck proof, not
    // capacity pressure (may mint past a dead key).
    birth_retry.then_some(DeferredBirth {
        image,
        file: file_slot,
        transient_pressure: false,
    })
}

/// Why one observed New candidate retained S1. Keep the paid association
/// finite; format the disclosure only after registration ownership ends.
#[derive(Clone, Copy)]
enum BirthRefusal {
    NoAdmission,
    Claim(Option<AttestationRefusal>),
    Unbound,
    AdmissionMismatch,
    Resource,
    Registration(crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal),
    Candidate,
    Native(crate::attach::BirthObservationRefusal),
    OriginalMismatch,
    Install(crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal),
    SegmentUnresumable,
    /// A segment-doomed birth while the adapter withholds its
    /// successor: the previous successor died without a validated
    /// birth, so the next one waits its backoff.
    SuccessorBackoff,
    StuckBarred,
    SessionUnhealthy,
    /// The binding's first call in the batch is its dead
    /// predecessor's (it ran before the batch's quarantine-end proof).
    PredecessorFirst,
}

impl BirthRefusal {
    /// Only capacity-class refusals that installed no grant and
    /// consumed no birth witness are transient: the registration
    /// reservation and the retained-birth slot both refuse before
    /// the original New moves into native observation, so a
    /// re-offered birth is the first one that can reach the seal.
    fn transient(self) -> bool {
        use crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal as R;
        matches!(
            self,
            Self::Resource | Self::Registration(R::Capacity | R::Storage)
        )
    }

    fn deferred_reason(self) -> String {
        match self {
            Self::Resource => "joint_birth_deferred_resource_capacity".into(),
            Self::Registration(refusal) => {
                format!("joint_birth_deferred_registration_{refusal:?}")
            }
            _ => self.reason(),
        }
    }

    fn reason(self) -> String {
        match self {
            Self::NoAdmission => "joint_birth_no_admission".into(),
            Self::Claim(Some(refusal)) => format!("joint_birth_claim_{refusal:?}"),
            Self::Claim(None) => "joint_birth_claim_missing".into(),
            Self::Unbound => "joint_birth_unbound".into(),
            Self::AdmissionMismatch => "joint_birth_admission_mismatch".into(),
            Self::Resource => "semantic_resource_capacity".into(),
            Self::Registration(refusal) => format!("joint_birth_registration_{refusal:?}"),
            Self::Candidate => "joint_birth_candidate_missing".into(),
            Self::Native(reason) => format!("joint_birth_native_{reason:?}"),
            Self::OriginalMismatch => "joint_birth_original_mismatch".into(),
            Self::Install(refusal) => format!("joint_birth_install_{refusal:?}"),
            Self::SegmentUnresumable => "joint_birth_install_segment_unresumable".into(),
            Self::SuccessorBackoff => "joint_birth_install_successor_backoff".into(),
            // Same strings as the post-install arm refusals they
            // mirror: early or late, the gap names one blocker.
            Self::StuckBarred => "joint_birth_reseed_stuck_barred".into(),
            Self::SessionUnhealthy => "joint_birth_reseed_session_unhealthy".into(),
            Self::PredecessorFirst => "joint_birth_predecessor_first".into(),
        }
    }
}

fn disclose_s1_birth_refusal(
    registry: &mut CallerRegistry,
    caller: Option<CallerId>,
    reason: String,
) {
    registry.record_gap(RegistryGap {
        caller,
        module: None,
        pid: None,
        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    });
}

/// A transiently refused birth disclosed as a delay, not a
/// permanent refusal: if the re-offered birth later installs,
/// this counted row is the exact record of the late start.
fn disclose_s1_birth_deferred(
    registry: &mut CallerRegistry,
    caller: Option<CallerId>,
    reason: String,
) {
    registry.record_gap(RegistryGap {
        caller,
        module: None,
        pid: None,
        subject: crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT.into(),
        reason,
        budget: None,
        units: None,
    });
}

/// Every (image, file) key holding a birth receipt in this
/// batch whose birth is not already a healthy duplicate,
/// deduplicated: the re-offer set for a batch-wide transient
/// refusal. A receipt whose every matched admission entry names
/// a key already holding an installed non-S1Only feed is the
/// same duplicate offer the per-key path would leave final
/// (`AlreadySelected`): re-offering it would evict a healthy
/// feed that never failed, so it is skipped. Receipts with no
/// matching entry, unheld keys, and S1Only-held keys still
/// re-offer, exactly as before — and so does a mixed receipt,
/// whose fresh partitions keep their birth.
/// One batch entry's re-offer lookup key: the journal binding
/// (domain, image cookie/exec, router) that receipts match.
type EntryBindingKey = (
    crate::attach::capture::NativeDomainId,
    u64,
    u64,
    crate::discovery::instances::InstanceId,
);

/// Index one batch's admission entries by journal binding (D3):
/// one pass here, then one probe per receipt instance in
/// [`birth_reoffer_keys`] — never a receipts × entries nest.
/// Buckets hold every input (duplicate bindings keep each entry:
/// the old scan evaluated each, so the index must not collapse
/// them); refused/missing inputs stay out, exactly as the scan
/// skipped them.
fn index_batch_entries(
    batch: &PreparedSemanticBatch,
) -> std::collections::HashMap<
    EntryBindingKey,
    Vec<&crate::discovery::caller_registry::instance_input::AdmittedInstanceCall>,
> {
    let mut by_binding = std::collections::HashMap::new();
    for entry in &batch.entries {
        let Some(Ok(input)) = entry.input.as_ref() else {
            continue;
        };
        let (domain, image, router, _) = input.journal_binding();
        by_binding
            .entry((domain, image.task_cookie, image.exec_id, router))
            .or_insert_with(Vec::new)
            .push(input);
    }
    by_binding
}

fn birth_reoffer_keys(
    registry: &CallerRegistry,
    batch: &PreparedSemanticBatch,
) -> Vec<(p11scope_ebpf_common::ImageIdentity, u32)> {
    let by_binding = index_batch_entries(batch);
    let mut keys: Vec<_> = batch
        .current
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .filter(|receipt| {
            // Skip only a wholly duplicated receipt: at least one
            // admission entry must match, and every matched entry
            // must name an installed non-S1Only feed that can no
            // longer upgrade (an upgrade-eligible S1Only birth
            // re-offers, exactly as the per-key path decides). A
            // mixed receipt re-offers, so its fresh partitions keep
            // their birth; unmatched routers need no decision.
            let mut matched = false;
            for router in receipt.instances() {
                let Some(bucket) = by_binding.get(&(
                    receipt.domain(),
                    receipt.image().task_cookie,
                    receipt.image().exec_id,
                    *router,
                )) else {
                    continue;
                };
                for input in bucket {
                    if !registry.held_feed_is_healthy_duplicate(input) {
                        return true;
                    }
                    matched = true;
                }
            }
            !matched
        })
        .map(|receipt| (receipt.image(), receipt.endpoint().file_slot))
        .collect();
    keys.sort_by_key(|(image, file)| (image.task_cookie, image.exec_id, *file));
    keys.dedup();
    keys
}

fn deferred_disposition(
    registry: &mut CallerRegistry,
    batch: &PreparedSemanticBatch,
    deferred_reason: String,
    original_reason: String,
) -> Vec<BirthReoffer> {
    // Batch-wide deferrals are always capacity-born (resource room,
    // association capacity, or a transient registration refusal at
    // the three call sites): never a mint trigger.
    let reoffers: Vec<BirthReoffer> = birth_reoffer_keys(registry, batch)
        .into_iter()
        .map(|(image, file)| BirthReoffer {
            caller: None,
            image,
            file,
            reason: original_reason.clone(),
            transient_pressure: true,
        })
        .collect();
    if reoffers.is_empty() {
        // Every birth-bearing receipt duplicates an installed
        // feed: nothing was delayed, so no delay is disclosed.
        return reoffers;
    }
    disclose_s1_birth_deferred(registry, None, deferred_reason);
    reoffers
}

/// OD33/R-50 wedge guard: latch the lane's journal linkage from its
/// drain producers, and bar the whole birth path when unlinked. A
/// Joint feed fed only bare CALL rows (no journal BEGIN/END) wedges
/// awaiting seals that never come, so an unlinked lane installs no
/// grant, reads no marker word, and makes no per-birth gap — it
/// records the one lane disclosure and reports zero installs, and the
/// batch stages S1 directly. Linked lanes run the birth path (`None`).
fn refuse_unlinked_joint_births(
    registry: &mut CallerRegistry,
    producers: &SessionDrainProducers,
) -> Option<PreparedBirthDisposition> {
    registry.note_journal_linked(producers.journal_linked());
    if producers.journal_linked() {
        return None;
    }
    registry.disclose_joint_journal_unavailable_once();
    // The Births phase calls this only after the domain check, so
    // the producers' domain is the batch's (an unlinked lane has
    // no outage to track: zero installs, zero refused).
    Some(PreparedBirthDisposition {
        installed: 0,
        reoffers: Vec::new(),
        pass: Some(BirthsPassAccounting {
            domain: producers.native_domain(),
            installed: 0,
            refused: 0,
            causes: Vec::new(),
        }),
    })
}

/// The existing single pending slot changes phase; preparation adds no queue.
pub(super) enum PendingSemanticBatch {
    Collected(SemanticBatch),
    Prepared(PreparedSemanticBatch),
}

impl From<SemanticBatch> for PendingSemanticBatch {
    fn from(batch: SemanticBatch) -> Self {
        Self::Collected(batch)
    }
}

impl PendingSemanticBatch {
    pub(super) fn min_outcome_position(&self) -> Option<u64> {
        match self {
            Self::Collected(batch) => batch.min_outcome_position(),
            Self::Prepared(batch) => batch
                .entries
                .get(batch.stage_cursor)
                .map(|entry| entry.token),
        }
    }

    pub(super) fn is_prepared(&self) -> bool {
        matches!(self, Self::Prepared(_))
    }
}

pub(super) struct PreparedAdmission {
    caller: Option<CallerId>,
    token: u64,
    input: Option<Result<AdmittedInstanceCall, ConversionRefusal>>,
    claim: Option<Result<JournalDomainProof, AttestationRefusal>>,
}

impl PreparedAdmission {
    pub(super) fn new(
        (caller, token, input): (
            Option<CallerId>,
            u64,
            Result<AdmittedInstanceCall, ConversionRefusal>,
        ),
    ) -> Self {
        Self {
            caller,
            token,
            input: Some(input),
            claim: None,
        }
    }

    /// Whether this admission, as its binding's first in the batch,
    /// defers the image's birth. A call claimed on a dead predecessor
    /// while a later incarnation is live executed before the batch's
    /// quarantine-end proof: it is the predecessor's call (staging
    /// accounts it there as plain S1). Its dead proof must not bind the
    /// successor's birth, and no later admission may govern either:
    /// the registry admits a grant only for the key's first staged
    /// call. The birth defers instead; the binding's next batch starts
    /// on the live successor.
    fn defers_birth(&self, adapter: &JournalAdapter) -> bool {
        matches!(&self.claim, Some(Ok(proof)) if adapter.predecessor_claimed(proof))
    }
}

/// One claim-scan step: the next claim. Admissions that cannot be
/// certified on this scan are marked plain S1 with their cause and
/// counted at reduction, never here.
pub(super) struct ClaimStep {
    pub(super) claim: Option<PreparedClaim>,
}

pub(super) struct PreparedH3 {
    pub(super) negatives: Vec<LaneNegative>,
    pub(super) staged_positions: Vec<Option<u64>>,
    pub(super) awaiting_floor: Option<u64>,
    pub(super) shed_floor: Option<u64>,
    pub(super) exhausted: bool,
}

/// Owns the original sorted inputs until each claim decision and staging move
/// completes. The cursor of one phase never acknowledges the other phase.
pub(crate) struct PreparedSemanticBatch {
    domain: NativeDomainId,
    entries: Vec<PreparedAdmission>,
    // Preserve actual H0 birth candidates for the later publication handoff.
    current: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
    registrations: crate::discovery::caller_registry::instance_input::JointRegistrationWindow,
    h3: PreparedH3,
    claim_cursor: usize,
    stage_cursor: usize,
    births_decided: bool,
    /// The birth funnel counted this batch's offers at a batch-wide
    /// refusal or disposal. Decided batches need no flag (their
    /// `births_decided` covers them); disposal paths count only
    /// batches with neither set, so a refused batch recounts nothing
    /// at the hold's abandon.
    birth_funnel_accounted: bool,
    // Buffers and nested owned payloads drop before their retained charge.
    storage: Option<ResourceLease>,
    /// Test-only legacy switch: file fingerprint claims even without
    /// a journal feed, so the differential test can compare the old
    /// path against the feed-less skip on identical sequences.
    #[cfg(test)]
    test_legacy_claims: bool,
}

/// Which unposeable prepare gate a test forces (see
/// `force_prepare_refusal_for_test`): each arm refuses with its
/// production variant and funnel note.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ForcePrepareRefusal {
    Duplicate,
    CapacityCount,
    CapacityBytes,
}

fn allocation_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(std::mem::size_of::<T>())?
        .checked_add(if capacity == 0 {
            0
        } else {
            OWNED_ALLOCATION_PADDING
        })
}

impl PreparedSemanticBatch {
    pub(super) fn new(
        domain: NativeDomainId,
        entries: Vec<PreparedAdmission>,
        current: Vec<crate::semantic_capture::CurrentPartitionReceipt>,
        registrations: crate::discovery::caller_registry::instance_input::JointRegistrationWindow,
        h3: PreparedH3,
    ) -> Self {
        Self {
            domain,
            entries,
            current,
            registrations,
            h3,
            claim_cursor: 0,
            stage_cursor: 0,
            births_decided: false,
            birth_funnel_accounted: false,
            storage: None,
            #[cfg(test)]
            test_legacy_claims: false,
        }
    }

    fn reserve_retention(&mut self, registry: &CallerRegistry) -> bool {
        // Synchronous S1 uses the same conversion temporaries as before.
        // Only the retained phase reserves their actual capacities, before
        // this owner enters the Session slot. Refusal drains direct S1 now.
        let bytes = (|| {
            let mut bytes = std::mem::size_of::<Self>()
                .checked_add(allocation_bytes::<PreparedAdmission>(
                    self.entries.capacity(),
                )?)?
                .checked_add(allocation_bytes::<
                    crate::semantic_capture::CurrentPartitionReceipt,
                >(self.current.capacity())?)?
                .checked_add(allocation_bytes::<LaneNegative>(
                    self.h3.negatives.capacity(),
                )?)?
                .checked_add(allocation_bytes::<Option<u64>>(
                    self.h3.staged_positions.capacity(),
                )?)?;
            for entry in &self.entries {
                if let Some(Ok(input)) = &entry.input {
                    bytes = bytes.checked_add(input.owned_storage_bytes()?)?;
                }
            }
            for receipt in &self.current {
                bytes = bytes.checked_add(receipt.owned_storage_bytes()?)?;
            }
            Some(bytes)
        })();
        self.storage = bytes.and_then(|bytes| registry.reserve_semantic_storage(bytes).ok());
        self.storage.is_some()
    }

    pub(crate) fn admissions(&self) -> impl Iterator<Item = &AdmittedInstanceCall> {
        self.entries
            .iter()
            .filter_map(|entry| entry.input.as_ref()?.as_ref().ok())
    }

    /// Original paid entry positions, including conversion refusals. The
    /// machine advances this index once rather than rescanning a suffix.
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn admission_at(&self, at: usize) -> Option<&AdmittedInstanceCall> {
        self.entries.get(at)?.input.as_ref()?.as_ref().ok()
    }

    pub(crate) fn current_receipts(&self) -> &[crate::semantic_capture::CurrentPartitionReceipt] {
        &self.current
    }

    /// Whether the birth funnel already counted this batch's offers:
    /// births decided at the association, or drops counted at a
    /// batch-wide refusal or disposal.
    pub(crate) fn birth_funnel_decided(&self) -> bool {
        self.births_decided || self.birth_funnel_accounted
    }

    /// Tests-only: whether each claimed admission, as its binding's
    /// first in the batch, would defer the birth
    /// ([`PreparedAdmission::defers_birth`]), in batch order.
    #[cfg(test)]
    pub(crate) fn birth_deferrals_for_test(&self, adapter: &JournalAdapter) -> Vec<bool> {
        self.entries
            .iter()
            .filter(|entry| entry.claim.is_some())
            .map(|entry| entry.defers_birth(adapter))
            .collect()
    }

    pub(crate) fn claims(
        &self,
    ) -> impl Iterator<Item = (u64, &Result<JournalDomainProof, AttestationRefusal>)> {
        self.entries
            .iter()
            .filter_map(|entry| Some((entry.token, entry.claim.as_ref()?)))
    }

    pub(crate) fn next_admission(&self) -> Option<&AdmittedInstanceCall> {
        self.entries[self.stage_cursor..]
            .iter()
            .find_map(|entry| entry.input.as_ref()?.as_ref().ok())
    }

    /// The staged caller and admission at the stage cursor, when the
    /// next `stage_next` call would stage an admitted call. Mirrors
    /// the staging guard exactly, custody conversion included: the
    /// caller passes the same pending-exit verdict `stage_next` will
    /// use, so the pre-grant disclosure peeks only inputs that will
    /// actually stage as admitted calls — a custody-refused input
    /// stages its single refusal, never a disclosure pair.
    pub(super) fn stage_peek(
        &self,
        pending_exit: impl Fn(CallerId) -> bool,
    ) -> Option<(Option<CallerId>, &AdmittedInstanceCall)> {
        if self.claim_cursor != self.entries.len() || self.stage_cursor >= self.claim_cursor {
            return None;
        }
        let entry = self.entries.get(self.stage_cursor)?;
        let input = entry.input.as_ref()?.as_ref().ok()?;
        if entry.caller.is_some_and(pending_exit) {
            return None;
        }
        Some((entry.caller, input))
    }

    pub(super) fn claim_next(
        &mut self,
        adapter: &mut JournalAdapter,
        ingested: &IngestedRaw,
        journal_feed: bool,
    ) -> Result<ClaimStep, RawQuantumRefusal> {
        #[cfg(test)]
        let journal_feed = journal_feed || self.test_legacy_claims;
        let mut next = self.claim_cursor;
        while let Some(entry) = self.entries.get_mut(next) {
            // Conversion refusals need no journal claim. Their original
            // positions remain owned until the staging/refusal cursor moves.
            if let Some(Ok(input)) = &mut entry.input {
                // An already-retained admission has no claim to make; a
                // rescan must not re-decide or re-count it.
                if input.plain_s1() {
                    next += 1;
                    continue;
                }
                // A void recorded wiping this admission's exact H8
                // original (a terminal whose BEGIN a void released):
                // shed it as plain S1 under the Voided cause instead
                // of claiming and staging an orphan head no seal can
                // account for. Exact wipe evidence only; not-yet-
                // ingested admissions are unaffected. The gap is
                // counted once at reduction, where the caller is
                // known; no claim classification stops the lane.
                if ingested.admission_voided(input, adapter) {
                    input.retain_as_plain_s1(PlainS1Cause::Voided);
                    next += 1;
                    continue;
                }
                if !ingested.matches_admission(input)
                    && !ingested.matches_retained_admission(input, adapter)
                {
                    // A stashed admission may no longer certify its
                    // retained original (a void wiped it, a taint
                    // removed it, a replay/duplicate/foreign row owns
                    // the invocation, or the caller supplied a stale
                    // ingest with no consistent origin). Observed
                    // history still counts: retain the call as plain S1
                    // under a named cause and keep scanning instead of
                    // refusing the whole semantic lane. The gap is
                    // counted once at reduction, where the caller is
                    // known; no claim classification stops the lane.
                    let cause = ingested.claim_refusal_cause(input, adapter);
                    if cause == PlainS1Cause::Unclaimable {
                        // The exact original is still retained and
                        // unclaimed, but this call can never certify it.
                        // Dispose it with the call (the reduction's gap
                        // already counts the lost per-key detail) so the
                        // key's next seal cannot find it unmatched and
                        // end per-key tracking for the image.
                        ingested.dispose_unclaimable_original(input, adapter);
                    }
                    input.retain_as_plain_s1(cause);
                    next += 1;
                    continue;
                }
                // Without a journal BEGIN feed no fingerprint claim can
                // ever be consumed: the store would fill after 2048
                // modeled calls and every later claim would pay prune
                // work before refusing. Bind the key only, so the
                // recorded proof still passes the later admission
                // checks while the claim store stays empty.
                let claim = if journal_feed {
                    adapter.attest_key(input)
                } else {
                    adapter.bind_admitted_key(input)
                };
                assert!(
                    entry.claim.is_none(),
                    "each actual original claim is retained once"
                );
                entry.claim = Some(claim);
                let token = entry.token;
                self.claim_cursor = next + 1;
                let step = self.claim_step(Some((token, claim)));
                return Ok(step);
            }
            next += 1;
        }
        self.claim_cursor = next;
        Ok(self.claim_step(None))
    }

    /// The next claim-scan step. Admissions retained as plain S1 ride
    /// the call to reduction and are counted there, never here.
    fn claim_step(&mut self, claim: Option<PreparedClaim>) -> ClaimStep {
        ClaimStep { claim }
    }

    pub(super) fn dispose_claims_s1(&mut self) {
        // Direct S1 has no object-proof claim. This records that disposition,
        // without manufacturing a journal proof or invoking the adapter.
        self.claim_cursor = self.entries.len();
    }

    /// Test-only: leave the claim scan one step short of the batch end,
    /// so staging finds an incomplete batch at its completion check.
    #[cfg(test)]
    pub(super) fn pose_incomplete_claim_scan_for_test(&mut self) {
        self.claim_cursor = self.claim_cursor.saturating_sub(1);
    }

    /// Test-only: restart the claim scan over entries already decided, so
    /// a rescan twin actually reaches the retained-as-plain-S1 guard.
    #[cfg(test)]
    pub(super) fn rewind_claims_for_test(&mut self) {
        assert!(
            self.entries.iter().all(|entry| entry.claim.is_none()),
            "only claim-free entries may be rescanned"
        );
        self.claim_cursor = 0;
    }

    /// Test-only: move the next prepared admission's H0 ordinal so its
    /// retained original can no longer certify it. The claim scan then
    /// retains it as plain S1 while the admission stays in its own
    /// quantum, the shape the birth association must skip.
    #[cfg(test)]
    pub(super) fn misalign_next_admission_ordinal_for_test(&mut self) {
        let input = self
            .entries
            .iter_mut()
            .find_map(|entry| match &mut entry.input {
                Some(Ok(input)) => Some(input),
                _ => None,
            })
            .expect("a prepared admission is present");
        input.misalign_h0_ordinal_for_test();
    }

    pub(super) fn stage_next(
        &mut self,
        registry: &mut CallerRegistry,
        seal_admission: &mut Option<AdmittedInstanceCall>,
        pending_exit: impl Fn(CallerId) -> bool,
    ) -> bool {
        if self.claim_cursor != self.entries.len() || self.stage_cursor >= self.claim_cursor {
            return false;
        }
        let Some(entry) = self.entries.get_mut(self.stage_cursor) else {
            return false;
        };
        let input = entry
            .input
            .take()
            .expect("only the original staging cursor moves an input");
        let input = if input.is_ok() && entry.caller.is_some_and(pending_exit) {
            Err(ConversionRefusal::Custody)
        } else {
            input
        };
        match input {
            Ok(input) => {
                if seal_admission.is_none() {
                    *seal_admission = Some(input.clone());
                }
                registry.observe_instance_semantic(input);
            }
            Err(reason) => {
                // A proved-irrelevant count-only setup call is disposed:
                // its position is already among the staged positions.
                // Every other refusal sheds its position as an H3 loss
                // barrier.
                if !reason.disposes_h3_position() {
                    self.h3.shed_floor = Some(
                        self.h3
                            .shed_floor
                            .map_or(entry.token, |at| at.min(entry.token)),
                    );
                }
                registry.record_gap(RegistryGap {
                    caller: entry.caller,
                    module: None,
                    pid: None,
                    subject: "semantic input refused".into(),
                    reason: reason.code().into(),
                    budget: None,
                    units: None,
                });
            }
        }
        self.stage_cursor += 1;
        true
    }

    fn complete(&self) -> bool {
        self.claim_cursor == self.entries.len() && self.stage_cursor == self.entries.len()
    }

    pub(super) fn into_h3(self) -> PreparedH3 {
        assert!(self.complete(), "H3 requires every original disposition");
        self.h3
    }
}

impl SessionFinalizerState {
    pub(super) fn take_collected(&mut self) -> Option<SemanticBatch> {
        if !matches!(
            self.pending_semantic,
            Some(PendingSemanticBatch::Collected(_))
        ) {
            return None;
        }
        match self.pending_semantic.take() {
            Some(PendingSemanticBatch::Collected(batch)) => Some(batch),
            Some(PendingSemanticBatch::Prepared(_)) | None => {
                unreachable!("the single handoff phase was checked before take")
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test fixtures move the actual validated New receipts from the owning
    /// slot into the existing birth verifier. The production prepared view
    /// remains read-only; no receipt or birth authority is copied or minted.
    #[cfg(test)]
    pub(crate) fn take_prepared_current_for_birth_test(
        &mut self,
    ) -> Option<Vec<crate::semantic_capture::CurrentPartitionReceipt>> {
        match self
            .semantic_finalizer
            .as_mut()?
            .pending_semantic
            .as_mut()?
        {
            PendingSemanticBatch::Prepared(batch) => Some(std::mem::take(&mut batch.current)),
            PendingSemanticBatch::Collected(_) => None,
        }
    }

    /// Test fixtures restage a duplicate registration window with the
    /// actual begin/end methods: the caller begins before staging the
    /// duplicate `NoteInstance`, then this ends and assigns the window.
    /// Production windows are built once at conversion; this repoints
    /// the prepared batch at honestly staged rows for the duplicate.
    #[cfg(test)]
    pub(crate) fn restage_prepared_registrations_for_test(
        &mut self,
        start: crate::discovery::caller_registry::instance_input::JointRegistrationStart,
    ) {
        let window = self.registry.end_joint_registrations(start);
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            panic!("a prepared batch owns the registration window");
        };
        batch.registrations = window;
    }

    pub(crate) fn prepared_semantic_batch(&self) -> Option<&PreparedSemanticBatch> {
        match self
            .semantic_finalizer
            .as_ref()?
            .pending_semantic
            .as_ref()?
        {
            PendingSemanticBatch::Prepared(batch) => Some(batch),
            PendingSemanticBatch::Collected(_) => None,
        }
    }

    /// D2 fault injection: overwrite the pending prepared batch's
    /// claim cursor (a stale-claim shape), so the next Births
    /// service hits the cursor refusal arm. Returns the prior
    /// cursor for restore, or None when no batch is pending.
    #[cfg(test)]
    pub(crate) fn pose_prepared_claim_cursor_for_test(&mut self, cursor: usize) -> Option<usize> {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return None;
        };
        Some(std::mem::replace(&mut batch.claim_cursor, cursor))
    }

    /// Test-only: drop the staged semantic batch, posing the
    /// nothing-staged state a fresh or post-finish lane holds.
    /// Reports whether a batch was dropped.
    #[cfg(test)]
    pub(crate) fn clear_staged_semantic_batch_for_test(&mut self) -> bool {
        self.semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.take())
            .is_some()
    }

    /// Whether the pending prepared batch is births-decided (its
    /// Ok tail or the D2 terminal wrapper marked it).
    #[cfg(test)]
    pub(crate) fn prepared_births_decided_for_test(&self) -> Option<bool> {
        self.prepared_semantic_batch()
            .map(|batch| batch.births_decided)
    }

    /// Staging progress for diagnosis: claim cursor, stage cursor, entry
    /// count, and whether the batch domain matches the lane.
    pub(crate) fn prepared_staging_progress(
        &self,
        lane: &AttestedSemanticLane,
    ) -> Option<(usize, usize, usize, bool)> {
        let batch = self.prepared_semantic_batch()?;
        Some((
            batch.claim_cursor,
            batch.stage_cursor,
            batch.entries.len(),
            batch.domain == lane.domain(),
        ))
    }

    /// Borrow the actual prepared originals beside the canonical capture
    /// owner for initial key binding and ingestion.
    pub(crate) fn prepared_joint_parts(
        &mut self,
    ) -> Option<(&PreparedSemanticBatch, &mut JointCaptureOwner)> {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_ref()
            .and_then(|state| state.pending_semantic.as_ref())
        else {
            return None;
        };
        Some((batch, &mut self.joint_capture))
    }

    /// One Births-pass epilogue (fix3 B1): every pass that decides
    /// births — the normal tail and each batch-wide Ok exit — sweeps
    /// expired taints, rows a newly stashed held-row blocker, and
    /// observes the pass's installs/refusals into the loss window,
    /// exactly once per pass. Takes disjoint fields (not `&mut self`)
    /// so early exits call it while their batch borrow is live. Err
    /// exits never reach this: the machine retries the undecided
    /// batch, and the deciding pass accounts. The repeat-decision
    /// exit never reaches it either: not a pass (its deciding pass
    /// already observed), so observing would corrupt the window.
    // Eight explicit parameters: the four disjoint pass borrows
    // (ungroupable — the batch borrow forbids `&mut self`) plus the
    // pass outcome. A bundle struct would rename, not reduce them.
    #[allow(clippy::too_many_arguments)]
    fn observe_births_pass_outcome(
        registry: &mut CallerRegistry,
        capture: &mut JointCaptureOwner,
        bindings: &SemanticBindingSet,
        window: &mut JointLossWindow,
        domain: NativeDomainId,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) {
        // r17: sweep TTL-expired taints every Births pass (f3's shape:
        // permanent taint + voidless run = eternal final refusals with
        // oracle-invisible coalesced repeats). Each expiry is a fresh
        // typed row (pass-ordinal reason, never coalesced): the fix
        // firing, visible. The sweep spends one 64-unit slice per
        // pass and resumes across passes (fix3 B2).
        let mut sweep_budget = crate::semantics_objects::journal::SCOPED_RECOVERY_SLICE;
        for expired in capture
            .adapter_mut()
            .sweep_expired_taints(&mut sweep_budget)
        {
            let caller = bindings
                .find_by_image(
                    domain,
                    p11scope_ebpf_common::ImageIdentity {
                        task_cookie: expired.image.0,
                        exec_id: expired.image.1,
                    },
                )
                .map(|binding| binding.caller());
            registry.record_gap(RegistryGap {
                caller,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_TAINT_EXPIRED_SUBJECT.into(),
                reason: format!(
                    "{} cause={} pruned={} pass={}",
                    crate::inventory_present::JOINT_TAINT_EXPIRED_REASON,
                    expired.cause.map_or("unknown", |cause| cause.label()),
                    expired.pruned_claims,
                    expired.pass,
                ),
                budget: None,
                units: None,
            });
        }
        // Held-row Capacity blocker, stashed by the fits arm and
        // rowed here (never mid-plan: the plan validates staged
        // lengths): each distinct upgrade-block reason rows once,
        // naming the drain state that holds refused births.
        if let Some(blocker) = registry.take_held_capacity_blocker_if_new() {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                reason: format!("joint_birth_capacity_held blocker={blocker}"),
                budget: None,
                units: None,
            });
        }
        // r17: loss-window row for this pass's refused offers (the
        // outage tracker emits on cadence + flush, so every
        // unattributed stretch lands timestamped typed rows).
        if let Some(row) = window.observe(installed, refused, causes) {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                reason: row.reason,
                budget: None,
                units: None,
            });
        }
    }

    /// One batch-wide deferral outcome for the three pressure
    /// exits (resource room, association capacity, transient
    /// registration): the disposition plus its pass accounting
    /// share this code, so all three state identically and the
    /// wrapper observes once. A deferred batch delays every
    /// birth-bearing offer (the per-key-consistent flow count);
    /// an all-duplicate batch delays nothing and only flushes.
    fn defer_batch_outcome(
        registry: &mut CallerRegistry,
        batch: &PreparedSemanticBatch,
        count: usize,
        deferred_reason: String,
        original_reason: String,
    ) -> PreparedBirthDisposition {
        let reoffers =
            deferred_disposition(registry, batch, deferred_reason, original_reason.clone());
        let delayed = if reoffers.is_empty() { 0 } else { count };
        PreparedBirthDisposition {
            installed: 0,
            reoffers,
            pass: Some(BirthsPassAccounting {
                domain: batch.domain,
                installed: 0,
                refused: delayed,
                causes: vec![original_reason],
            }),
        }
    }

    /// Stop-time flush of the pending loss window (fix3 B1): the
    /// settled-aggregate finish calls this after every lane stopped,
    /// so a trailing outage rows exactly once instead of dropping
    /// with the run. Returns whether a row staged; a repeat finds a
    /// drained window and stages nothing.
    pub(crate) fn flush_joint_loss_window_for_final(&mut self) -> bool {
        let Some(row) = self.joint_loss_window.flush() else {
            return false;
        };
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: row.reason,
            budget: None,
            units: None,
        });
        true
    }

    /// Test-only pose of a pending loss-window outage: the exact
    /// state refused Births passes leave, so early-exit twins drive
    /// the production exit against a pending window without staging
    /// sequential batches on one coordinator.
    #[cfg(test)]
    pub(crate) fn pose_joint_loss_window_for_test(
        &mut self,
        installed: usize,
        refused: usize,
        causes: &[String],
    ) {
        let _ = self.joint_loss_window.observe(installed, refused, causes);
    }

    /// Test-only read of the pending loss-window outage.
    #[cfg(test)]
    pub(crate) fn joint_loss_window_pending_for_test(&self) -> (u32, u64) {
        self.joint_loss_window.pending_for_test()
    }

    /// Test-only arm for the prepare gates whose triggers no fixture
    /// can pose (a duplicated association needs two receipts sharing
    /// one instance; the capacity gates need a `usize`-scale instance
    /// sum): the armed gate refuses with its production variant and
    /// funnel note, so the twin pins everything downstream of the
    /// trigger. One-shot, cleared when read.
    #[cfg(test)]
    pub(crate) fn force_prepare_refusal_for_test(&mut self, site: ForcePrepareRefusal) {
        self.test_force_prepare_refusal = Some(site);
    }

    /// Take the one-shot forced arm for one gate. Takes only the
    /// flag slot (not `&mut self`) so gates can read it while the
    /// staged batch stays borrowed.
    #[cfg(test)]
    fn take_forced_prepare_refusal(
        slot: &mut Option<ForcePrepareRefusal>,
        site: ForcePrepareRefusal,
    ) -> bool {
        if *slot == Some(site) {
            *slot = None;
            true
        } else {
            false
        }
    }

    /// Join the paid actual claim result to the original New exactly once.
    /// Native I/O borrows only disjoint registry/binding/adapter fields; no
    /// callback owns or replaces the coordinator. Storage failure precedes
    /// New consumption, while native/deadline refusal is final disclosed S1.
    pub(crate) fn prepare_joint_births(
        &mut self,
        ingested: &IngestedRaw,
        producers: &SessionDrainProducers,
        births: &mut RetainedJointBirths,
        mut consume: impl FnMut(
            crate::semantic_capture::H0BirthCandidate,
            Option<crate::semantic_capture::CommittedAbsenceBirth>,
            &AdmittedInstanceCall,
            &SemanticCallerBinding,
            &JournalDomainProof,
            &JournalAdapter,
        ) -> Result<
            crate::semantic_capture::RetainedBirthWitness,
            crate::attach::BirthObservationRefusal,
        >,
    ) -> Result<PreparedBirthDisposition, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter();
        if let Err(refusal) = ingested.validate_owner(adapter, producers) {
            if let Some(PendingSemanticBatch::Prepared(batch)) = self
                .semantic_finalizer
                .as_mut()
                .and_then(|state| state.pending_semantic.as_mut())
            {
                note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_owner);
            }
            return Err(refusal);
        }
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Err(RawQuantumRefusal::Admission);
        };
        if batch.domain != producers.native_domain() {
            note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_owner);
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if batch.births_decided {
            // Not a pass: the wrapper observes nothing for a
            // repeat (the loss-window and staged gaps stay exactly
            // as the deciding pass left them).
            return Ok(PreparedBirthDisposition {
                installed: 0,
                reoffers: Vec::new(),
                pass: None,
            });
        }
        if batch.claim_cursor != batch.entries.len() || batch.stage_cursor != 0 {
            note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_cursor);
            return Err(RawQuantumRefusal::Admission);
        }
        let mut preamble_failed = false;
        for entry in &batch.entries {
            // An admission retained as plain S1 is not claimed as
            // Joint evidence: it stages no birth and names no original.
            if let Some(Ok(input)) = &entry.input
                && !input.plain_s1()
                && (entry.claim.is_none()
                    || entry.token != input.h0_ordinal()
                    || (!ingested.matches_admission(input)
                        && !ingested.matches_retained_admission(input, adapter)))
            {
                preamble_failed = true;
                break;
            }
        }
        if preamble_failed {
            note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_entry);
            return Err(RawQuantumRefusal::Admission);
        }
        // OD33/R-50 wedge guard, after the admission preamble (whose
        // refusals stand unchanged) and before any birth work: an
        // unlinked lane decides zero births here, like the empty and
        // capacity paths below.
        if let Some(disposition) = refuse_unlinked_joint_births(&mut self.registry, producers) {
            if let Some(PendingSemanticBatch::Prepared(batch)) = self
                .semantic_finalizer
                .as_mut()
                .and_then(|state| state.pending_semantic.as_mut())
            {
                let drops = crate::semantic_capture::count_birth_receipts(batch.current_receipts());
                self.joint_birth_funnel.unlinked =
                    self.joint_birth_funnel.unlinked.saturating_add(drops);
                batch.births_decided = true;
            }
            // Unlinked drops count exactly in the funnel beside the
            // once-per-lane disclosure; the wrapper observes the
            // zeroed accounting the guard filled (an unlinked lane
            // has no outage to track: the window only flushes, and
            // accumulating would restate the pinned one-disclosure
            // contract).
            return Ok(disposition);
        }
        let sum = batch
            .current
            .iter()
            .filter(|receipt| receipt.birth_quantum().is_some())
            .try_fold(0usize, |count, receipt| {
                count.checked_add(receipt.instances().len())
            });
        let overflowed = sum.is_none();
        #[cfg(test)]
        let overflowed = overflowed
            || Self::take_forced_prepare_refusal(
                &mut self.test_force_prepare_refusal,
                ForcePrepareRefusal::CapacityCount,
            );
        let count = match sum {
            Some(count) if !overflowed => count,
            _ => {
                note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_capacity_count);
                return Err(RawQuantumRefusal::Capacity);
            }
        };
        if count == 0 {
            batch.births_decided = true;
            let domain = batch.domain;
            // A birthless pass still observes (flush-only): the
            // wrapper runs the sweep and the window flush.
            return Ok(PreparedBirthDisposition {
                installed: 0,
                reoffers: Vec::new(),
                pass: Some(BirthsPassAccounting {
                    domain,
                    installed: 0,
                    refused: 0,
                    causes: Vec::new(),
                }),
            });
        }
        let sized = allocation_bytes::<BirthAssociation>(count);
        let sizing_failed = sized.is_none();
        #[cfg(test)]
        let sizing_failed = sizing_failed
            || Self::take_forced_prepare_refusal(
                &mut self.test_force_prepare_refusal,
                ForcePrepareRefusal::CapacityBytes,
            );
        let reserve = self.registry.semantic_storage_reserver();
        let bytes = match sized {
            Some(bytes) if !sizing_failed => bytes,
            _ => {
                note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_capacity_bytes);
                return Err(RawQuantumRefusal::Capacity);
            }
        };
        let Ok(_association_storage) = reserve.reserve(bytes) else {
            batch.births_decided = true;
            return Ok(Self::defer_batch_outcome(
                &mut self.registry,
                batch,
                count,
                "joint_birth_deferred_resource_capacity".into(),
                "semantic_resource_capacity".into(),
            ));
        };
        let mut association = Vec::<BirthAssociation>::new();
        if association.try_reserve_exact(count).is_err() {
            batch.births_decided = true;
            return Ok(Self::defer_batch_outcome(
                &mut self.registry,
                batch,
                count,
                "joint_birth_deferred_association_capacity".into(),
                "joint_birth_association_capacity".into(),
            ));
        }
        assert!(
            association.capacity() <= count,
            "original association index was precharged"
        );
        for (current, receipt) in batch.current.iter().enumerate() {
            let Some(quantum) = receipt.birth_quantum() else {
                continue;
            };
            let image = receipt.image();
            for router in receipt.instances() {
                association.push(BirthAssociation {
                    image_router: ((image.task_cookie, image.exec_id), router.get()),
                    quantum,
                    current,
                    entry: None,
                    matched_sibling: false,
                    refusal: None,
                    deferred: None,
                });
            }
        }
        // One increasing admission walk. The first entry for an exact
        // origin remains authoritative, even if its later claim refused.
        let inputs = batch.entries.iter().enumerate().filter_map(|(at, entry)| {
            let input = entry.input.as_ref()?.as_ref().ok()?;
            if input.plain_s1() {
                return None;
            }
            let (_, image, router, _) = input.journal_binding();
            let origin = input.collected_origin()?.quantum();
            Some((
                at,
                ((image.task_cookie, image.exec_id), router.get()),
                origin,
            ))
        });
        let duplicated = associate_birth_origins(&mut association, inputs).is_err();
        #[cfg(test)]
        let duplicated = duplicated
            || Self::take_forced_prepare_refusal(
                &mut self.test_force_prepare_refusal,
                ForcePrepareRefusal::Duplicate,
            );
        if duplicated {
            note_prepare_birth_drop(batch, &mut self.joint_birth_funnel.prepare_duplicate);
            return Err(RawQuantumRefusal::Admission);
        }
        // Descending original positions allow moving each Current once with
        // swap_remove; earlier indices remain valid without another table.
        association.sort_unstable_by_key(|link| {
            (
                std::cmp::Reverse(link.current),
                link.entry.unwrap_or(usize::MAX),
            )
        });
        let mut registrations = match self.registry.joint_registration_plan() {
            Ok(registrations) => registrations,
            Err(refusal) => {
                batch.births_decided = true;
                let refusal = BirthRefusal::Registration(refusal);
                if refusal.transient() {
                    return Ok(Self::defer_batch_outcome(
                        &mut self.registry,
                        batch,
                        count,
                        refusal.deferred_reason(),
                        refusal.reason(),
                    ));
                }
                let reason = refusal.reason();
                disclose_s1_birth_refusal(&mut self.registry, None, reason.clone());
                let domain = batch.domain;
                return Ok(PreparedBirthDisposition {
                    installed: 0,
                    reoffers: Vec::new(),
                    pass: Some(BirthsPassAccounting {
                        domain,
                        installed: 0,
                        refused: count,
                        causes: vec![reason],
                    }),
                });
            }
        };
        batch.births_decided = true;
        let mut installed = 0;
        let mut cursor = 0;
        while cursor < association.len() {
            // A refusal may not stage a gap while the registration plan
            // retains its original positions: the next sibling still
            // needs that same unchanged index.
            let first = cursor;
            let current = association[cursor].current;
            let entry = association[cursor].entry;
            while cursor < association.len() && association[cursor].current == current {
                cursor += 1;
            }
            let Some(entry) = entry else {
                let receipt = &batch.current[current];
                association[first].refusal = Some((
                    self.semantic_bindings
                        .find_by_image(batch.domain, receipt.image())
                        .map(|binding| binding.caller()),
                    BirthRefusal::NoAdmission,
                ));
                // A stale sibling cannot re-offer a file beneath a
                // uniquely matched receipt. The matched candidate owns
                // its normal retry/refusal policy; this row stays S1.
                if may_reoffer_unmatched_receipt(&association[first..cursor]) {
                    association[first].deferred = retry_without_admission_deferral(
                        receipt.birth_retry(),
                        receipt.image(),
                        receipt.endpoint().file_slot,
                    );
                }
                continue;
            };
            let Some(Ok(input)) = batch.entries[entry].input.as_ref() else {
                unreachable!("original index was checked");
            };
            let caller = Some(input.journal_binding().3);
            let proof = match batch.entries[entry].claim {
                Some(Ok(proof)) => proof,
                // The FIRST actual same-key original governs this batch's
                // feed selection. A later Ok cannot replace a refused claim.
                claim => {
                    association[first].refusal =
                        Some((caller, BirthRefusal::Claim(claim.and_then(Result::err))));
                    continue;
                }
            };
            // The binding's first call is the dead predecessor's (it ran
            // before this batch's quarantine-end proof): its proof must
            // not bind the successor's birth, and the registry admits a
            // grant only for the key's first staged call. Defer: the
            // calls stay S1 under the named delay, and the re-offer
            // evicts and re-mints the observation, so the next batch
            // binds a fresh key whose birth installs cleanly.
            if batch.entries[entry].defers_birth(adapter) {
                let receipt = &batch.current[current];
                association[first].refusal = Some((caller, BirthRefusal::PredecessorFirst));
                // Stuck proof, not pressure: may mint past a dead key.
                association[first].deferred = Some(DeferredBirth {
                    image: receipt.image(),
                    file: receipt.endpoint().file_slot,
                    transient_pressure: false,
                });
                continue;
            }
            let Some(binding) = self.semantic_bindings.get(input.journal_binding().3) else {
                association[first].refusal = Some((caller, BirthRefusal::Unbound));
                continue;
            };
            let receipt = &batch.current[current];
            if !receipt.matches_birth_admission(input, binding, &proof) {
                association[first].refusal = Some((caller, BirthRefusal::AdmissionMismatch));
                continue;
            }
            // Captured while the receipt sits at `current`: the
            // re-offer key if a capacity arm below refuses.
            let reoffer_key = (receipt.image(), receipt.endpoint().file_slot);
            // A validated healthy duplicate resolves before any per-key
            // witness allocation: AlreadySelected stays final with no
            // deferral, no re-offer and no eviction. All other keys —
            // pristine upgrades, drained S1Only rows, genuine pressure —
            // keep the witness-first order below.
            if registrations.peek_healthy_duplicate(input, &batch.registrations) {
                association[first].refusal = Some((
                    caller,
                    BirthRefusal::Registration(
                        crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal::AlreadySelected,
                    ),
                ));
                continue;
            }
            // The deterministic early gates (B3, round 13) are read
            // before any fallible reservation: a birth they refuse is
            // final whatever the resource room, so a full witness table
            // must never turn it into a deferred resource refusal (and
            // a re-offer) or charge witness capacity for it. No feed
            // mutation happens between here and the gates below, so
            // the verdicts cannot go stale.
            let segment_doomed = registrations.joint_reselect_segment_doomed(input, &proof);
            let stuck_barred = registrations.joint_reselect_stuck_barred(input, &proof);
            let unhealthy = registrations.joint_reselect_unhealthy(input);
            let early_refused = unhealthy || segment_doomed || stuck_barred;
            let reserved = if early_refused {
                None
            } else {
                let Ok(slot) = births.reserve_for_current(
                    &reserve,
                    receipt,
                    &mut self.joint_birth_funnel.resource,
                ) else {
                    association[first].refusal = Some((caller, BirthRefusal::Resource));
                    association[first].deferred = Some(DeferredBirth {
                        image: reoffer_key.0,
                        file: reoffer_key.1,
                        transient_pressure: true,
                    });
                    continue;
                };
                Some(slot)
            };
            let reservation = if early_refused {
                None
            } else {
                Some(match registrations.reserve(input, &batch.registrations) {
                    Ok(reservation) => reservation,
                    Err(refusal) => {
                        // AlreadySelected on an S1Only feed means the
                        // registration drained before this first birth:
                        // the same transient skew as a capacity wall,
                        // recoverable by the same bounded re-offer. An
                        // AlreadySelected Joint feed is a healthy
                        // duplicate offer and stays final.
                        let selected_s1only = refusal
                        == crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal::AlreadySelected
                        && registrations.admitted_feed_is_s1only(input);
                        let refusal = BirthRefusal::Registration(refusal);
                        // Deferred only on transient pressure (capacity,
                        // storage, or the same transient skew): never a
                        // mint trigger.
                        if refusal.transient() || selected_s1only {
                            association[first].deferred = Some(DeferredBirth {
                                image: reoffer_key.0,
                                file: reoffer_key.1,
                                transient_pressure: true,
                            });
                        }
                        association[first].refusal = Some((caller, refusal));
                        continue;
                    }
                })
            };
            let receipt = batch.current.swap_remove(current);
            let candidate = match receipt.into_birth_candidate() {
                Ok(candidate) => candidate,
                Err(receipt) => {
                    batch.current.push(receipt);
                    association[first].refusal = Some((caller, BirthRefusal::Candidate));
                    continue;
                }
            };
            // Early gates before native consume, in the arm's own
            // precedence (health, then segment doom, then the stuck
            // bar): each refuses here — final, never deferred —
            // instead of installing a grant and retaining a witness
            // only for the arm to refuse it. Live, installed-then-
            // refused reseeds filled the 4,096 witness slots and
            // stopped the lane on provider storage; the probes keep
            // the table for births that can arm. A queued rebirth
            // retries from the next fresh proof (refinds re-offer;
            // voids lift the bar, as does a served cooldown in a
            // healthy session; clean passes open the window). The
            // cooldown tick runs after this pass's births, so the pass
            // that serves it still refuses StuckBarred and the reseed
            // re-offers on the next pass (one pass of delay).
            // Worst case a probe misses and the arm refuses as before.
            if unhealthy {
                drop(reservation);
                drop(reserved);
                association[first].refusal = Some((caller, BirthRefusal::SessionUnhealthy));
                continue;
            }
            // Last gate before native consume: a same-proof birth for
            // a fallback-closed proof-destroyed feed would install a
            // grant and retain a witness only for the drain to
            // refuse it as segment-unresumable, so it refuses here
            // instead — final, never deferred (no fresh instance
            // escapes its own proof's doom). Worst case the probe
            // misses and the drain refuses as before.
            if segment_doomed {
                drop(reservation);
                drop(reserved);
                // The adapter's successor decision names the wait: a
                // backoff after an unproductive successor, or the plain
                // doom (no successor may mint for this proof yet).
                let refusal = if adapter.successor_backoff_for(&proof).is_some() {
                    BirthRefusal::SuccessorBackoff
                } else {
                    BirthRefusal::SegmentUnresumable
                };
                association[first].refusal = Some((caller, refusal));
                continue;
            }
            if stuck_barred {
                drop(reservation);
                drop(reserved);
                association[first].refusal = Some((caller, BirthRefusal::StuckBarred));
                continue;
            }
            // Every early gate refused above, so both reservations exist.
            let (Some(mut slot), Some(reservation)) = (reserved, reservation) else {
                unreachable!("only an early-refused birth skips its reservations");
            };
            let absence = slot.take_absence();
            let witness = match consume(candidate, absence, input, binding, &proof, adapter) {
                Ok(witness) => witness,
                Err(reason) => {
                    drop(reservation);
                    drop(slot);
                    association[first].refusal = Some((caller, BirthRefusal::Native(reason)));
                    continue;
                }
            };
            if !witness.matches_original(input, binding, &proof) || !slot.accepts(&witness) {
                drop(reservation);
                drop(slot);
                association[first].refusal = Some((caller, BirthRefusal::OriginalMismatch));
                continue;
            }
            if let Err((reservation, refusal)) = reservation.install(input, &witness) {
                drop(reservation);
                association[first].refusal = Some((caller, BirthRefusal::Install(refusal)));
                continue;
            }
            slot.retain(witness);
            // An install clears the key's decline streak: pressure
            // cleared for this key, so a later episode gets a fresh
            // bounded grace instead of inheriting this one's.
            self.birth_decline_streak.remove(&(
                reoffer_key.0.task_cookie,
                reoffer_key.0.exec_id,
                reoffer_key.1,
            ));
            installed += 1;
        }
        drop(registrations);
        // The normal tail states its pass accounting beside every
        // batch-wide Ok exit above; the wrapper observes once.
        let refused_causes: Vec<String> = association
            .iter()
            .filter_map(|link| link.refusal.map(|(_, refusal)| refusal.reason()))
            .collect();
        let pass = BirthsPassAccounting {
            domain: batch.domain,
            installed,
            refused: refused_causes.len(),
            causes: refused_causes,
        };
        let mut reoffers = Vec::new();
        for link in &association {
            if let Some((caller, refusal)) = link.refusal {
                match &link.deferred {
                    Some(deferred) => {
                        disclose_s1_birth_deferred(
                            &mut self.registry,
                            caller,
                            refusal.deferred_reason(),
                        );
                        reoffers.push(BirthReoffer {
                            caller,
                            image: deferred.image,
                            file: deferred.file,
                            reason: refusal.reason(),
                            transient_pressure: deferred.transient_pressure,
                        });
                    }
                    _ => {
                        disclose_s1_birth_refusal(&mut self.registry, caller, refusal.reason());
                    }
                }
            }
        }
        births.order_for_native_reads();
        self.joint_births_installed = self.joint_births_installed.saturating_add(installed as u64);
        Ok(PreparedBirthDisposition {
            installed,
            reoffers,
            pass: Some(pass),
        })
    }

    /// D2 structural exit: the ONLY production caller path from
    /// Phase::Births into birth preparation, and the single
    /// per-pass accounting point. Every Ok exit of
    /// `prepare_joint_births` states its pass accounting in the
    /// disposition (the struct field makes a silent exit
    /// uncompilable), and this wrapper observes it exactly once
    /// here — no other `observe_births_pass_outcome` call exists.
    /// A repeat on an already-decided batch is not a pass (its
    /// accounting is `None`: nothing observed). Err is terminal
    /// for the batch (fail closed) EXCEPT a batch that is not
    /// this lane's: owner refusals (`is_owner_refusal` — the
    /// `validate_owner` set) re-raise untouched (never marked,
    /// never charged) so the machine retains Births as before;
    /// every other refusal is accounted once as a typed, counted
    /// loss row with the refusal reason, the batch is marked
    /// decided, and the machine continues with the next pass —
    /// never latched, never retried.
    pub(crate) fn decide_joint_births(
        &mut self,
        ingested: &IngestedRaw,
        producers: &SessionDrainProducers,
        births: &mut RetainedJointBirths,
        consume: impl FnMut(
            crate::semantic_capture::H0BirthCandidate,
            Option<crate::semantic_capture::CommittedAbsenceBirth>,
            &AdmittedInstanceCall,
            &SemanticCallerBinding,
            &JournalDomainProof,
            &JournalAdapter,
        ) -> Result<
            crate::semantic_capture::RetainedBirthWitness,
            crate::attach::BirthObservationRefusal,
        >,
    ) -> Result<PreparedBirthDisposition, RawQuantumRefusal> {
        let disposition = match self.prepare_joint_births(ingested, producers, births, consume) {
            Ok(disposition) => disposition,
            // Not this lane's batch: retain untouched, exactly as
            // before (no decided mark, no loss row — only
            // preparation's pre-existing funnel note stands).
            // The owner set is exhaustive by construction (a new
            // refusal variant fails to compile until classified).
            Err(refusal) if refusal.is_owner_refusal() => return Err(refusal),
            Err(refusal) => {
                let reason = format!("joint_birth_terminal_{}", refusal.code());
                // The affected births at receipt granularity: the
                // instance-granularity count may itself be the
                // overflow, but birth-bearing receipts are always
                // countable. No pending batch means no prepared
                // births (affected zero, nothing to mark decided).
                let (domain, affected) = match self
                    .semantic_finalizer
                    .as_mut()
                    .and_then(|state| state.pending_semantic.as_mut())
                {
                    Some(PendingSemanticBatch::Prepared(batch)) => {
                        let affected = batch
                            .current
                            .iter()
                            .filter(|receipt| receipt.birth_quantum().is_some())
                            .count();
                        batch.births_decided = true;
                        (batch.domain, affected)
                    }
                    _ => (producers.native_domain(), 0),
                };
                disclose_s1_birth_refusal(&mut self.registry, None, reason.clone());
                PreparedBirthDisposition {
                    installed: 0,
                    reoffers: Vec::new(),
                    pass: Some(BirthsPassAccounting {
                        domain,
                        installed: 0,
                        refused: affected,
                        causes: vec![reason],
                    }),
                }
            }
        };
        // The single accounting point: every pass — Ok exits and
        // terminal refusals alike — observes here, exactly once.
        // Repeats carry no accounting and observe nothing.
        if let Some(pass) = &disposition.pass {
            Self::observe_births_pass_outcome(
                &mut self.registry,
                &mut self.joint_capture,
                &self.semantic_bindings,
                &mut self.joint_loss_window,
                pass.domain,
                pass.installed,
                pass.refused,
                &pass.causes,
            );
        }
        Ok(disposition)
    }

    /// A deferred birth whose re-offer could not run (budget
    /// spent, or no live capture to re-mint on) lands its
    /// original refusal here, exactly once, under the permanent
    /// retained-S1 subject. Only the Joint machine calls this,
    /// once per disposition re-offer it failed to arm.
    pub(crate) fn disclose_birth_reoffer_exhausted(&mut self, reoffer: &BirthReoffer) {
        self.joint_birth_funnel.reoffer_exhausted =
            self.joint_birth_funnel.reoffer_exhausted.saturating_add(1);
        disclose_s1_birth_refusal(&mut self.registry, reoffer.caller, reoffer.reason.clone());
    }

    /// Count one armed deferred re-offer beside its delay gap. Only
    /// the Joint machine calls this, once per disposition re-offer
    /// the lane evicted and re-minted.
    pub(crate) fn note_birth_reoffer_armed(&mut self) {
        self.joint_birth_funnel.reoffer_armed =
            self.joint_birth_funnel.reoffer_armed.saturating_add(1);
    }

    /// The Joint machine's Births tail, after the decision: queue
    /// this pass's re-offers, execute a bounded share of the waiting
    /// re-offers, tick the reseed cooldowns and fallback backoffs,
    /// queue still-awaiting feeds, then process reseed work items.
    /// The pass spends at most [`BIRTHS_TAIL_UNITS_PER_PASS`] leaf
    /// units in total: one per executed re-offer, one per cleared
    /// journal key and one per re-armed router row, and one for any
    /// reseed slice that touched no row (an unknown, retired, empty
    /// or shell-lane image), so every pass with work makes progress.
    /// Re-offers leave one unit to a waiting reseed backlog, so
    /// neither queue starves. A reseed image clears all its pinned
    /// bootstrap cuts before any of its router retries re-arm (a
    /// birth offered on a re-armed retry must never meet a stale
    /// cut); a partly processed image resumes at the queue's front
    /// with its cursor. `capture` is the lane's live capture (`None`
    /// on a shell lane: re-offers land final, re-arms touch
    /// nothing). Only the Joint machine calls this, once per Births
    /// step.
    pub(crate) fn run_births_tail(
        &mut self,
        reoffers: Vec<BirthReoffer>,
        mut capture: Option<&mut crate::semantic_capture::SemanticCapture>,
    ) -> BirthsTailPass {
        use crate::discovery::caller_registry::instance_input::ReseedCursor;
        let mut pass = BirthsTailPass::default();
        for reoffer in reoffers {
            if self.births_reoffer_queue.len() >= crate::discovery::instances::MAX_PENDING {
                // Past the pending cap the re-offer lands its
                // original refusal final, counted, exactly once.
                self.disclose_birth_reoffer_exhausted(&reoffer);
                pass.reoffers_refused_full += 1;
                continue;
            }
            self.births_reoffer_queue.push_back(reoffer);
        }
        let mut units = BIRTHS_TAIL_UNITS_PER_PASS;
        // Arms the router left unarmed at its retry cap since the
        // last disclosure: counted and named first, so the
        // disclosure never starves behind a backlog.
        units -= self.disclose_retry_unarmed_at_cap(&mut capture, &mut pass);
        // Each re-offer spends its full unit cost (its partition
        // walks included) before it runs; one that does not fit
        // what is left waits at the front for the next pass.
        let share = units - usize::from(self.registry.joint_reseed_waiting() > 0);
        let mut spent = 0usize;
        while let Some(next) = self.births_reoffer_queue.front() {
            let cost = birth_reoffer_units(capture.as_deref().map_or(0, |capture| {
                capture.reoffer_partitions(next.image, next.file)
            }));
            if cost > BIRTH_REOFFER_MAX_UNITS {
                if spent + 1 > share {
                    break;
                }
                if let Some(reoffer) = self.births_reoffer_queue.pop_front() {
                    self.disclose_birth_reoffer_oversized(&reoffer);
                }
                pass.reoffers_refused_oversized += 1;
                spent += 1;
                continue;
            }
            if spent + cost > share {
                break;
            }
            let Some(reoffer) = self.births_reoffer_queue.pop_front() else {
                break;
            };
            match capture.as_deref_mut() {
                Some(capture) => {
                    self.execute_birth_reoffer(capture, &reoffer);
                }
                None => self.disclose_birth_reoffer_exhausted(&reoffer),
            }
            pass.reoffers += 1;
            spent += cost;
        }
        units -= spent;
        self.tick_reseed_cooldowns();
        // The same pass unit serves every fallback successor backoff
        // (the adapter owns that decision).
        self.joint_capture.adapter_mut().tick_fallback_backoff();
        self.queue_reseed_for_awaiting_feeds();
        while units > 0 {
            let Some(mut work) = self.registry.pop_joint_reseed() else {
                break;
            };
            let image = work.image;
            let mut rows = 0usize;
            loop {
                let left = units - rows;
                match work.cursor {
                    ReseedCursor::Fresh => {
                        let end = self
                            .joint_capture
                            .adapter()
                            .image_key_extent(image.task_cookie, image.exec_id);
                        work.cursor = ReseedCursor::Clear { next: 0, end };
                    }
                    ReseedCursor::Clear { next, end } if next < end => {
                        if left == 0 {
                            break;
                        }
                        let at = self.joint_capture.adapter_mut().clear_bootstraps_slice(
                            image.task_cookie,
                            image.exec_id,
                            next,
                            end,
                            left,
                        );
                        let cleared = at.min(end).saturating_sub(next).min(left);
                        rows += cleared;
                        pass.cleared += cleared;
                        work.cursor = ReseedCursor::Clear { next: at, end };
                    }
                    ReseedCursor::Clear { .. } => {
                        pass.rearm_started.push(image);
                        work.cursor = capture
                            .as_deref_mut()
                            .and_then(|capture| capture.open_rearm(image))
                            .map_or(ReseedCursor::Done, ReseedCursor::Rearm);
                    }
                    ReseedCursor::Rearm(cursor) => {
                        if left == 0 {
                            break;
                        }
                        let Some(capture) = capture.as_deref_mut() else {
                            work.cursor = ReseedCursor::Done;
                            continue;
                        };
                        let slice = capture.rearm_image_slice(image, cursor, left);
                        rows += slice.rows;
                        pass.rearm_rows += slice.rows;
                        pass.rearmed += slice.rearmed;
                        // The rows the re-arm could not arm (table at
                        // its cap): counted here, and named through the
                        // router's unarmed-at-cap disclosure.
                        self.joint_birth_funnel.rearm_unarmed = self
                            .joint_birth_funnel
                            .rearm_unarmed
                            .saturating_add((slice.rows - slice.rearmed) as u64);
                        work.cursor = slice.rest.map_or(ReseedCursor::Done, ReseedCursor::Rearm);
                    }
                    ReseedCursor::Done => break,
                }
            }
            // A slice that touched no row still costs one unit, so a
            // backlog of empty or void images drains at a bounded
            // rate instead of in one pass.
            units -= rows.max(1);
            if work.cursor == ReseedCursor::Done {
                self.registry.finish_joint_reseed(image);
                pass.images_done += 1;
            } else {
                self.registry.requeue_joint_reseed_front(work);
            }
        }
        // This pass's own re-arm shortfall discloses now when a unit
        // is left (else first thing next pass).
        if units > 0 {
            units -= self.disclose_retry_unarmed_at_cap(&mut capture, &mut pass);
        }
        pass.units = BIRTHS_TAIL_UNITS_PER_PASS - units;
        pass.reoffers_waiting = self.births_reoffer_queue.len();
        pass.reseed_waiting = self.registry.joint_reseed_waiting();
        #[cfg(test)]
        {
            self.last_births_tail = Some(pass.clone());
        }
        pass
    }

    /// Disclose the birth-retry arms the live capture's router left
    /// unarmed at its retry cap since the last disclosure, inside
    /// the Births tail: one unit when anything was disclosed, else
    /// none (a shell lane has no router). The tally a pass leaves
    /// (its stride spent re-arming) waits for the next pass or for
    /// the terminal drain ([`Self::drain_retry_unarmed_at_cap`]).
    fn disclose_retry_unarmed_at_cap(
        &mut self,
        capture: &mut Option<&mut crate::semantic_capture::SemanticCapture>,
        pass: &mut BirthsTailPass,
    ) -> usize {
        let Some(capture) = capture.as_deref_mut() else {
            return 0;
        };
        let unarmed = capture.take_retry_unarmed_at_cap();
        if !self.record_retry_unarmed_at_cap(unarmed) {
            return 0;
        }
        pass.unarmed_disclosed = pass.unarmed_disclosed.saturating_add(unarmed);
        1
    }

    /// Terminal drain of a lane's undisclosed unarmed-at-cap tally:
    /// every stop disclosure (before its funnel line) and the final
    /// dispatcher call this, after which the lane runs no Births
    /// pass, so no refusal ends the run uncounted. Whether a row
    /// staged.
    pub(crate) fn drain_retry_unarmed_at_cap(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) -> bool {
        self.record_retry_unarmed_at_cap(lane.take_retry_unarmed_at_cap())
    }

    /// The one disclosure of refused retry arms: the count adds to
    /// the funnel, and one deferred gap row (caller-less, fixed
    /// reason) grows its repeats by exactly that count, so the gap
    /// output carries every refusal. Whether a row staged.
    pub(crate) fn record_retry_unarmed_at_cap(&mut self, unarmed: u64) -> bool {
        if unarmed == 0 {
            return false;
        }
        self.joint_birth_funnel.retry_unarmed_at_cap = self
            .joint_birth_funnel
            .retry_unarmed_at_cap
            .saturating_add(unarmed);
        self.registry.record_gap_repeated(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT.into(),
                reason: crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON.into(),
                budget: None,
                units: None,
            },
            unarmed,
        );
        true
    }

    /// A deferred birth whose re-offer costs more than any Births pass
    /// can spend ([`BIRTH_REOFFER_MAX_UNITS`]) lands its original
    /// refusal here, final, counted and named. Only
    /// [`Self::run_births_tail`] calls this.
    fn disclose_birth_reoffer_oversized(&mut self, reoffer: &BirthReoffer) {
        self.joint_birth_funnel.reoffer_oversized =
            self.joint_birth_funnel.reoffer_oversized.saturating_add(1);
        disclose_s1_birth_refusal(
            &mut self.registry,
            reoffer.caller,
            format!("{} reoffer_oversized", reoffer.reason),
        );
    }

    /// The last Births tail pass's typed accounting (tests only).
    #[cfg(test)]
    pub(crate) fn last_births_tail_for_test(&self) -> Option<&BirthsTailPass> {
        self.last_births_tail.as_ref()
    }

    /// Execute one deferred birth re-offer on its live capture:
    /// evict and re-mint only when no applied registry key holds the
    /// observed instances (nothing to orphan); a registered key's
    /// feed survives on its own re-arm retries instead, and the
    /// original refusal lands final as declined. A birth-stranded
    /// row (touched, never Joint: no upgrade path, no receipt for
    /// re-arm retries) can never birth on its own row, so declining
    /// would strand it S1Only for the run; evict it like an
    /// unregistered key so a fresh instance re-registers pristine
    /// and carries the birth. Only the Joint machine calls this,
    /// once per disposition re-offer. Returns whether the capture
    /// evicted.
    pub(crate) fn execute_birth_reoffer(
        &mut self,
        capture: &mut crate::semantic_capture::SemanticCapture,
        reoffer: &BirthReoffer,
    ) -> bool {
        let routers = capture.current_routers_for(reoffer.image, reoffer.file);
        let protected = self
            .registry
            .joint_image_router_registered(reoffer.image, &routers);
        let stranded = protected
            && self
                .registry
                .joint_image_router_birth_stranded(reoffer.image, &routers);
        // r17 s4: every attempt counts (declines AND remints). Past
        // the cap the re-offer rows a FRESH typed ttl_exhausted row
        // (strikes-ordinal reason, never coalesced) and keeps trying:
        // stopping remints would block the M1 transfer (no (X,B)
        // filing, heads stuck forever). Remints transfer stale heads
        // and converge; declines past cap just row. An install still
        // resets (fresh cycle).
        let retry_key = (
            reoffer.image.task_cookie,
            reoffer.image.exec_id,
            reoffer.file,
        );
        let retry_count = self
            .birth_decline_streak
            .get(&retry_key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.birth_decline_streak.insert(retry_key, retry_count);
        if retry_count > MAX_BIRTH_DECLINES_PER_KEY {
            self.disclose_birth_reoffer_ttl_exhausted(reoffer, retry_count, &routers);
        }
        if (!protected || stranded) && capture.reoffer_birth_for(reoffer.image, reoffer.file) {
            self.note_birth_reoffer_armed();
            return true;
        }
        // Name the no-evict outcome (diagnostics only; every row
        // below is unchanged): a stranded row whose capture holds
        // no birth state, or an unprotected key with none, can
        // neither evict nor remint.
        if stranded {
            self.note_reoffer_no_evict(reoffer.caller, "stranded_no_reoffer_birth");
        } else if !protected {
            self.note_reoffer_no_evict(reoffer.caller, "unprotected_no_reoffer_birth");
        }
        if protected && !stranded {
            // Bounded decline: a protected feed reaching the cap never
            // recovers on re-arm retries (the joint wedge), so the
            // lane evicts it like a stranded row when eviction is
            // structurally safe — a fresh instance re-registers
            // pristine and carries the birth. Each decline stays a
            // named gap; the eviction budget still caps the splits,
            // and an unevictable row lands final exhausted.
            // Counted above (all attempts share one streak per key).
            let count = retry_count;
            let evictable = self
                .registry
                .joint_image_router_evict_safe(reoffer.image, &routers)
                .is_some();
            // Name the failed evict gate (diagnostics only): the
            // decline cap is spent and structural safety refuses
            // the eviction that would re-open births.
            if count >= MAX_BIRTH_DECLINES_PER_KEY && !evictable {
                let gate = self
                    .registry
                    .joint_image_router_evict_unsafe_reason(reoffer.image, &routers)
                    .unwrap_or("unknown");
                self.note_reoffer_no_evict(reoffer.caller, gate);
            }
            if count >= MAX_BIRTH_DECLINES_PER_KEY
                && evictable
                && capture.reoffer_birth_for(reoffer.image, reoffer.file)
            {
                // No reset here: only an install clears the streak, so
                // a wedge that survives its evict fails fast to final
                // exhausted (still named) instead of re-earning grace
                // it never uses. The eviction budget still caps splits.
                self.note_birth_reoffer_armed();
                return true;
            }
            if count >= MAX_BIRTH_DECLINES_PER_KEY {
                self.disclose_birth_reoffer_exhausted(reoffer);
            } else {
                self.disclose_birth_reoffer_declined(reoffer);
            }
        } else {
            self.disclose_birth_reoffer_exhausted(reoffer);
        }
        false
    }

    /// Row one distinct no-evict reason (diagnostics only): why a
    /// birth re-offer neither evicted nor reminted. Only
    /// [`Self::execute_birth_reoffer`] calls this.
    fn note_reoffer_no_evict(&mut self, caller: Option<CallerId>, reason: &str) {
        if self.registry.note_evict_unsafe_once(reason) {
            disclose_s1_birth_refusal(
                &mut self.registry,
                caller,
                format!("joint_birth_reoffer_no_evict {reason}"),
            );
        }
    }

    /// A deferred birth whose re-offer was declined to protect its
    /// registered feed lands its original refusal here, exactly
    /// once, under the permanent retained-S1 subject. Only
    /// [`Self::execute_birth_reoffer`] calls this.
    pub(crate) fn disclose_birth_reoffer_declined(&mut self, reoffer: &BirthReoffer) {
        self.joint_birth_funnel.reoffer_declined =
            self.joint_birth_funnel.reoffer_declined.saturating_add(1);
        disclose_s1_birth_refusal(&mut self.registry, reoffer.caller, reoffer.reason.clone());
    }

    /// A deferred birth re-offered past the attempt cap (r17 s4):
    /// stale proof or persistent pressure, never installing. Rows a
    /// FRESH typed `ttl_exhausted` row (original cause plus strikes
    /// ordinal, never coalesced) but keeps trying (r3-s1: stopping
    /// remints blocks the M1 transfer and wedges heads forever).
    /// When the binding is successorless (uses-only, genesis dead:
    /// r2-s1), also mints a uses-quorum successor so the NEXT pass
    /// binds live and attribution resumes — with its own recovery
    /// row. Only the Joint machine calls this, once per capped
    /// re-offer. Fix2: capacity-born re-offers never mint or retire
    /// (a healthy key under pressure survives); stuck-proof
    /// re-offers mint only past a dead or fenced-doomed binding key,
    /// and every retirement counts its orphaned claims in the row.
    pub(crate) fn disclose_birth_reoffer_ttl_exhausted(
        &mut self,
        reoffer: &BirthReoffer,
        strikes: u32,
        routers: &[crate::discovery::instances::InstanceId],
    ) {
        self.joint_birth_funnel.reoffer_ttl_exhausted = self
            .joint_birth_funnel
            .reoffer_ttl_exhausted
            .saturating_add(1);
        self.registry.record_gap(RegistryGap {
            caller: reoffer.caller,
            module: None,
            pid: None,
            subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: format!("{} ttl_exhausted strikes={strikes}", reoffer.reason),
            budget: None,
            units: None,
        });
        // Capacity pressure never retires: four passes of witness or
        // storage pressure are not proof the live key is dead. The
        // ttl row above already names the episode; no mint follows.
        if reoffer.transient_pressure {
            return;
        }
        // Mint for every currently observed router of the key (r6-f3:
        // first-router-only minted 69× on churn bindings while the
        // signer's own binding starved). The mint resolves the stuck
        // binding by caller; healthy, tainted, voidless,
        // already-minted and raced bindings refuse silently under
        // this row, while budget exhaustion and binding ambiguity
        // row their own typed refusal. One row per outcome (pass
        // plus router ordinals keep same-pass rows distinct) keeps
        // each visible.
        for router in routers {
            let outcome = self.joint_capture.adapter_mut().mint_uses_successor(
                (reoffer.image.task_cookie, reoffer.image.exec_id),
                router.get(),
                reoffer.caller.map(|caller| caller.0),
            );
            let pass = self.joint_capture.adapter().fallback_pass_clock();
            match outcome {
                Ok(minted) => self.registry.record_gap(RegistryGap {
                    caller: reoffer.caller,
                    module: None,
                    pid: None,
                    subject: crate::inventory_present::JOINT_USES_QUORUM_SUBJECT.into(),
                    reason: format!(
                        "{} uses_quorum pass={pass} router={} retired={} orphaned={}",
                        crate::inventory_present::JOINT_REENTRY_COMPLETED_REASON,
                        router.get(),
                        minted.retired,
                        minted.orphaned_claims,
                    ),
                    budget: None,
                    units: None,
                }),
                Err(
                    refusal @ (crate::semantics_objects::journal::UsesQuorumRefusal::KeysExhausted
                    | crate::semantics_objects::journal::UsesQuorumRefusal::AmbiguousBinding),
                ) => {
                    let cause = match refusal {
                        crate::semantics_objects::journal::UsesQuorumRefusal::KeysExhausted => {
                            "keys_exhausted"
                        }
                        _ => "ambiguous_binding",
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: reoffer.caller,
                        module: None,
                        pid: None,
                        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                        reason: format!(
                            "joint_uses_quorum_refused {cause} router={} pass={pass}",
                            router.get()
                        ),
                        budget: None,
                        units: None,
                    });
                }
                Err(_) => {}
            }
        }
    }

    /// Diagnostic-only birth funnel for the stop disclosure.
    pub(crate) fn joint_birth_funnel(&self) -> &JointBirthFunnel {
        &self.joint_birth_funnel
    }

    /// Diagnostic-only installed births for the stop disclosure.
    pub(crate) fn joint_births_installed(&self) -> u64 {
        self.joint_births_installed
    }

    /// The idle machine walks actual accepted image bindings and actual
    /// attached targets, including providers absent from the Mapped catalog.
    /// Only disjoint binding/adapter borrows cross the native acquisition.
    pub(crate) fn joint_absence_parts(
        &mut self,
        at: usize,
    ) -> Option<(&SemanticCallerBinding, &mut JournalAdapter)> {
        Some((
            self.semantic_bindings.bindings.get(at)?,
            self.joint_capture.adapter_mut(),
        ))
    }

    pub(crate) fn joint_absence_binding(&self, at: usize) -> Option<&SemanticCallerBinding> {
        self.semantic_bindings.bindings.get(at)
    }

    /// The absence-scan revision for Idle invalidation: bumped only when
    /// binding membership, order, scope or providers actually change.
    pub(crate) fn semantic_absence_revision(&self) -> u64 {
        self.semantic_bindings.absence_revision()
    }

    pub(crate) fn prepare_staged_semantic_batch(
        &mut self,
        lane: &mut AttestedSemanticLane,
        floor: Option<u64>,
    ) -> Result<(), SemanticRefusal> {
        let floor = floor
            .into_iter()
            .chain(
                self.joint_publication
                    .as_ref()
                    .and_then(|pending| pending.cut_barrier),
            )
            .max();
        let state = self
            .semantic_finalizer
            .as_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if state.domain != lane.domain() {
            return Err(SemanticRefusal::Unavailable);
        }
        let batch = state.take_collected().ok_or(SemanticRefusal::Unavailable)?;
        let mut prepared = self
            .prepare_semantic_batch(lane, batch, floor)
            .ok_or(SemanticRefusal::Unavailable)?;
        if !prepared.reserve_retention(&self.registry) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "semantic handoff storage refused".into(),
                reason: "semantic_resource_capacity".into(),
                budget: None,
                units: None,
            });
            self.drain_prepared_s1(&mut prepared, BirthDisposeCause::StorageRefused);
            self.finish_semantic_preparation(prepared, lane.stash_pending_floor());
            return Err(SemanticRefusal::ProviderStorage);
        }
        self.semantic_finalizer
            .as_mut()
            .expect("matching namespace retained")
            .pending_semantic = Some(PendingSemanticBatch::Prepared(prepared));
        Ok(())
    }

    /// The exact original ingestion precedes every claim. A refused proof
    /// leaves the original inputs and both phase cursors untouched.
    pub(crate) fn claim_next_prepared_admission(
        &mut self,
        producers: &SessionDrainProducers,
        ingested: &IngestedRaw,
    ) -> Result<Option<PreparedClaim>, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter_mut();
        ingested.validate_owner(adapter, producers)?;
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            return Ok(None);
        };
        if batch.domain != producers.native_domain() {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        let step = batch.claim_next(adapter, ingested, producers.journal_linked())?;
        Ok(step.claim)
    }

    /// Test-only legacy switch for the pending batch: file fingerprint
    /// claims even without a journal feed. The differential test sets
    /// this after every preparation on its legacy arm.
    #[cfg(test)]
    pub(crate) fn set_prepared_legacy_claims_for_test(&mut self, on: bool) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.test_legacy_claims = on;
        }
    }

    /// Test-only: pose an incomplete claim scan on the pending prepared
    /// batch (see [`PreparedSemanticBatch::pose_incomplete_claim_scan_for_test`]).
    #[cfg(test)]
    pub(crate) fn pose_incomplete_claim_scan_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.pose_incomplete_claim_scan_for_test();
        }
    }

    /// Test-only: pose a birth offer on one current receipt of the
    /// pending prepared batch. The quarantine-end birth twin offers the
    /// birth a reseed retry would mint (its binding already ended that
    /// retry with real routed calls, and evicting for a real re-mint
    /// would reset the router state its mint reads).
    #[cfg(test)]
    pub(crate) fn inject_current_birth_for_test(
        &mut self,
        index: usize,
        birth: (
            u64,
            crate::semantics_objects::journal::JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        ),
    ) {
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        else {
            panic!("the birth pose needs a pending prepared batch");
        };
        batch.current[index].pose_birth_for_test(birth);
    }

    /// Test-only: rescan already-decided claims so a rescan twin reaches
    /// the retained-as-plain-S1 guard in `claim_next`.
    #[cfg(test)]
    pub(crate) fn rewind_prepared_claims_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.rewind_claims_for_test();
        }
    }

    /// Test-only: misalign the next prepared admission's H0 ordinal so the
    /// claim scan retains it as plain S1 within its own quantum.
    #[cfg(test)]
    pub(crate) fn misalign_next_prepared_ordinal_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.misalign_next_admission_ordinal_for_test();
        }
    }

    /// Test-only: pose the pending prepared batch's domain, so a
    /// Staging twin can stage a genuine `ForeignCapture` latch with
    /// the adapter untouched (resync stays possible, unlike the
    /// stopped-adapter pose, which can only pin the latch itself).
    /// The posed domain dies with the abandoned batch; recovery
    /// prepares fresh.
    #[cfg(test)]
    pub(crate) fn pose_prepared_batch_domain_for_test(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            batch.domain = domain;
        }
    }

    /// Test-only: supersede the pending prepared batch's first
    /// attested claim, so a stuck-bar pressure cell births onto the
    /// next incarnation its two-quantum fixture never mints. The
    /// posed proof keeps the binding and era, bumps the incarnation,
    /// and still matches its admission (incarnation is not part of
    /// the admission match); the mint it mimics is pinned at the
    /// adapter. The posed claim dies with the abandoned batch.
    #[cfg(test)]
    pub(crate) fn pose_first_claim_superseding_for_test(&mut self) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            for entry in &mut batch.entries {
                if let Some(Ok(proof)) = entry.claim.as_mut() {
                    *proof = proof.superseding_for_test();
                    break;
                }
            }
        }
    }

    pub(crate) fn dispose_prepared_claims_s1(&mut self) {
        self.dispose_prepared_claims_s1_for_cause(BirthDisposeCause::S1Finalize);
    }

    /// Dispose prepared claims to S1, counting the batch's offers at
    /// the disposing cause unless births already decided or counted.
    pub(crate) fn dispose_prepared_claims_s1_for_cause(&mut self, cause: BirthDisposeCause) {
        if let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.as_mut())
        {
            Self::note_disposed_births(&mut self.joint_birth_funnel, batch, cause);
            batch.dispose_claims_s1();
        }
    }

    /// Count one disposed batch's birth-bearing receipts at its
    /// disposing cause, unless births already decided or counted.
    fn note_disposed_births(
        funnel: &mut JointBirthFunnel,
        prepared: &mut PreparedSemanticBatch,
        cause: BirthDisposeCause,
    ) {
        if prepared.births_decided || prepared.birth_funnel_accounted {
            return;
        }
        let drops = crate::semantic_capture::count_birth_receipts(prepared.current_receipts());
        prepared.birth_funnel_accounted = true;
        let bucket = match cause {
            BirthDisposeCause::SkippedNoGrant => &mut funnel.skip_no_grant,
            BirthDisposeCause::SkippedEmpty => &mut funnel.skip_empty,
            BirthDisposeCause::Abandoned => &mut funnel.abandoned_prepared,
            BirthDisposeCause::StorageRefused => &mut funnel.storage_refused,
            BirthDisposeCause::S1Finalize => &mut funnel.s1_finalize,
        };
        *bucket = bucket.saturating_add(drops);
    }

    pub(crate) fn stage_next_prepared_admission(
        &mut self,
        pre_grant: bool,
        journal_linked: bool,
    ) -> bool {
        let Some(state) = self.semantic_finalizer.as_mut() else {
            return false;
        };
        let Some(PendingSemanticBatch::Prepared(batch)) = state.pending_semantic.as_mut() else {
            return false;
        };
        // Pre-grant staging on a linked lane discloses why each staged
        // admission's Joint bind refused, read-only through the
        // adapter: the retained S1 row carries the refusal the birth
        // would have hit. Unlinked lanes never disclose per birth —
        // they keep the one O0 lane row. The peek takes the same
        // pending-exit verdict the staging below will use, so a
        // custody-refused input skips the disclosure.
        if pre_grant
            && journal_linked
            && let Some((caller, input)) =
                batch.stage_peek(|caller| self.adapter.leader_exit_pending(caller))
            && let Err(refusal) = self.joint_capture.adapter().probe_admitted_key(input)
        {
            disclose_s1_birth_refusal(
                &mut self.registry,
                caller,
                BirthRefusal::Claim(Some(refusal)).reason(),
            );
        }
        batch.stage_next(&mut self.registry, &mut state.seal_admission, |caller| {
            self.adapter.leader_exit_pending(caller)
        })
    }

    /// Preserve the actual negative subject before moving the original
    /// admission into registry staging. Adjudication waits until H9 has joined
    /// its own originals; a foreign proof cannot move either phase cursor.
    pub(crate) fn stage_next_prepared_admission_with_disposition(
        &mut self,
        producers: &SessionDrainProducers,
        ingested: &mut IngestedRaw,
    ) -> Result<bool, RawQuantumRefusal> {
        let adapter = self.joint_capture.adapter_mut();
        ingested.validate_owner(adapter, producers)?;
        let Some(state) = self.semantic_finalizer.as_mut() else {
            return Ok(false);
        };
        let Some(PendingSemanticBatch::Prepared(batch)) = state.pending_semantic.as_mut() else {
            return Ok(false);
        };
        if batch.domain != producers.native_domain() {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if batch.claim_cursor != batch.entries.len() || batch.stage_cursor >= batch.claim_cursor {
            return Ok(false);
        }
        // Stream order: an admission whose own claim sits on a dead
        // predecessor while a later incarnation of its binding is live
        // executed before that binding's quarantine-end proof. It is the
        // predecessor's call: account its claim and original under the
        // predecessor and reduce it as plain S1 under a named counted
        // gap, on either feed mode. Neither the successor's S1-only
        // subject check nor its seal ever sees it (one O(1) decision per
        // staging step). A refused retirement still releases the exact
        // original under its own orphan gap, so the successor never waits
        // on it; only an unreleasable original refuses the step, and the
        // re-arm then recovers the quantum with counted gaps.
        {
            let entry = &mut batch.entries[batch.stage_cursor];
            if let (Some(Ok(input)), Some(Ok(proof))) = (entry.input.as_mut(), entry.claim.as_ref())
                && !input.plain_s1()
                && adapter.predecessor_claimed(proof)
            {
                match adapter.retire_predecessor_original(input, proof) {
                    PredecessorRetireOutcome::Retired
                    | PredecessorRetireOutcome::NothingRetained => {
                        input.retain_as_plain_s1(PlainS1Cause::Predecessor);
                    }
                    PredecessorRetireOutcome::Orphaned
                        if adapter.release_orphaned_predecessor_original(input, proof) =>
                    {
                        input.retain_as_plain_s1(PlainS1Cause::PredecessorOrphan);
                    }
                    PredecessorRetireOutcome::Orphaned => {
                        return Err(RawQuantumRefusal::Admission);
                    }
                }
            }
        }
        // No H8 association, no H8 subject: ordinary rows without
        // journal rows stage S1 directly. Associated originals still
        // take the strict disposition below.
        let mut removed_by_taint = false;
        if let Some(Ok(input)) = batch.entries[batch.stage_cursor].input.as_ref()
            && !input.plain_s1()
            && input.joint_resource_origin().is_some()
            && self.registry.admitted_feed_is_s1only(input)
            && crate::kinds::function_id(&input.s1_facts().function)
                .and_then(crate::semantics_objects::journal::endpoint_class)
                == Some(crate::semantics_objects::journal::EndpointClass::ModeledAffecting)
        {
            let marked = ingested
                .disposition_s1only_original(adapter, producers, input)
                .map(|disposition| disposition.consume_for(input));
            match marked {
                Ok(consumed) => {
                    let marked = consumed?;
                    if marked {
                        // Diagnostic-only: the mark committed. A
                        // released-tainted disposition marks nothing and
                        // leaves the counter unchanged.
                        self.joint_subject_marks = self.joint_subject_marks.saturating_add(1);
                    }
                }
                // An image taint that landed after the claim scan (a
                // claim ambiguity the scan itself found) removed the
                // exact original: the call still counts, as plain S1
                // under the claim step's own cause, and the quantum
                // goes on instead of abandoning every staged call.
                Err(RawQuantumRefusal::Admission) if adapter.original_removed_by_taint(input) => {
                    removed_by_taint = true;
                }
                Err(refusal) => return Err(refusal),
            }
        }
        if removed_by_taint
            && let Some(Ok(input)) = batch.entries[batch.stage_cursor].input.as_mut()
        {
            input.retain_as_plain_s1(PlainS1Cause::Unretained);
        }
        Ok(
            batch.stage_next(&mut self.registry, &mut state.seal_admission, |caller| {
                self.adapter.leader_exit_pending(caller)
            }),
        )
    }

    pub(crate) fn finish_prepared_semantic_batch(&mut self, lane: &AttestedSemanticLane) -> bool {
        if !self
            .prepared_semantic_batch()
            .is_some_and(|batch| batch.domain == lane.domain() && batch.complete())
        {
            return false;
        }
        let Some(PendingSemanticBatch::Prepared(batch)) = self
            .semantic_finalizer
            .as_mut()
            .and_then(|state| state.pending_semantic.take())
        else {
            unreachable!("complete matching prepared handoff checked before take");
        };
        self.finish_semantic_preparation(batch, lane.stash_pending_floor());
        true
    }

    pub(super) fn drain_prepared_s1(
        &mut self,
        prepared: &mut PreparedSemanticBatch,
        cause: BirthDisposeCause,
    ) {
        Self::note_disposed_births(&mut self.joint_birth_funnel, prepared, cause);
        prepared.dispose_claims_s1();
        let state = self
            .semantic_finalizer
            .as_mut()
            .expect("matching finalizer namespace retained");
        while prepared.stage_next(&mut self.registry, &mut state.seal_admission, |caller| {
            self.adapter.leader_exit_pending(caller)
        }) {}
    }
}

/// OD33/R-50 wedge-guard decisions: the Joint birth path latches the
/// lane's journal linkage from its drain producers and, unlinked,
/// installs nothing — one disclosure, no marker read, no per-birth
/// gap. Birth-to-grant mapping on linked lanes is covered by the
/// Joint suites driving `prepare_joint_births` with linked producers.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::RegistryLimits;

    fn unlinked_producers() -> SessionDrainProducers {
        SessionDrainProducers::test_pair_unlinked(
            NativeDomainId::mint(),
            crate::events::EventsDomain::test_standin(0xc011),
        )
    }

    fn linked_producers() -> SessionDrainProducers {
        SessionDrainProducers::test_pair(
            NativeDomainId::mint(),
            crate::events::EventsDomain::test_standin(0xc011),
        )
    }

    /// The association-allocation guard overflows closed: exact small
    /// reservations, `None` past `usize`, so the capacity-bytes gate
    /// fails closed instead of under-reserving.
    #[test]
    fn allocation_bytes_overflow_fails_closed() {
        use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        assert_eq!(allocation_bytes::<u8>(0), Some(0));
        assert_eq!(
            allocation_bytes::<u8>(4),
            Some(4 + OWNED_ALLOCATION_PADDING)
        );
        assert_eq!(allocation_bytes::<BirthAssociation>(usize::MAX), None);
        assert_eq!(
            allocation_bytes::<BirthAssociation>(usize::MAX / size_of::<BirthAssociation>() + 1),
            None
        );
    }

    fn empty_registry() -> CallerRegistry {
        CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"))
    }

    /// A birth-bearing receipt with no admission entry refuses
    /// `NoAdmission`, and a sighting retry additionally defers for
    /// re-offer (a fresh instance re-attempts the birth) instead of
    /// silently stranding the wait; other receipts defer nothing.
    #[test]
    fn retry_without_admission_defers_for_reoffer() {
        let image = p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        let deferred = retry_without_admission_deferral(true, image, 3)
            .expect("retries re-offer for a fresh instance");
        assert_eq!(deferred.image, image);
        assert_eq!(deferred.file, 3);
        assert!(
            !deferred.transient_pressure,
            "a receipt retry is stuck proof, not pressure"
        );
        assert!(
            retry_without_admission_deferral(false, image, 3).is_none(),
            "plain receipts defer nothing"
        );
    }

    #[test]
    fn unlinked_producers_bar_joint_births() {
        let mut registry = empty_registry();
        let producers = unlinked_producers();
        let disposition = refuse_unlinked_joint_births(&mut registry, &producers)
            .expect("unlinked births bar at once");
        assert_eq!(disposition.installed, 0, "no grant staged");
        assert!(
            !registry.journal_linked(),
            "the lane latches its producers' linkage"
        );
        assert_eq!(
            registry.staged_scope_gaps_for_test(),
            [(
                "per-key tracking is off; this capture keeps S1 mechanisms and API results"
                    .to_string(),
                "joint_journal_unavailable".to_string()
            )],
            "one lane disclosure"
        );
        registry.publish();
        assert_eq!(registry.gaps().len(), 1);
        assert_eq!(registry.gap_repeats(), &[1]);
    }

    #[test]
    fn linked_producers_do_not_bar_joint_births() {
        let mut registry = empty_registry();
        let producers = linked_producers();
        assert!(
            refuse_unlinked_joint_births(&mut registry, &producers).is_none(),
            "linked lanes run the birth path"
        );
        assert!(registry.journal_linked());
        assert!(registry.staged_scope_gaps_for_test().is_empty());
    }

    /// The Births phase consults the unlinked guard after the admission
    /// preamble (whose refusals stand unchanged) and before any birth
    /// work: no grant staged, no marker word read (the consume closure
    /// never runs), no per-birth gap. The stray-grant backstop in
    /// `apply_instance` covers any grant that still arrives.
    #[test]
    fn prepare_joint_births_calls_the_unlinked_guard_first() {
        let production = crate::test_support::split_sources::production(
            "src/discovery/inventory_coordinator/semantics/joint.rs",
        );
        let start = production
            .find("pub(crate) fn prepare_joint_births(")
            .expect("Births phase present");
        let end = production[start..]
            .find("pub(crate) fn joint_absence_parts(")
            .expect("next phase follows the Births phase");
        let body = &production[start..start + end];
        let guard = body
            .find("refuse_unlinked_joint_births")
            .expect("the Births phase consults the unlinked guard");
        for anchor in [
            "reserve_for_current",
            "consume(candidate",
            "disclose_s1_birth_refusal",
        ] {
            let work = body
                .find(anchor)
                .unwrap_or_else(|| panic!("birth-work anchor present: {anchor}"));
            assert!(
                guard < work,
                "the guard runs before any birth work ({anchor})"
            );
        }
        for anchor in [
            "validate_owner",
            "ForeignCapture",
            "births_decided",
            "claim_cursor",
        ] {
            let admitted = body
                .find(anchor)
                .unwrap_or_else(|| panic!("admission anchor present: {anchor}"));
            assert!(
                admitted < guard,
                "the guard runs after the admission preamble ({anchor})"
            );
        }
    }

    /// Association-capacity call-site pin: the batch-wide
    /// `BirthAssociation` table is precharged
    /// (`allocation_bytes`), budget-reserved, then
    /// `try_reserve_exact`ed; an allocation failure defers the
    /// whole batch with the
    /// `joint_birth_deferred_association_capacity` /
    /// `joint_birth_association_capacity` tokens through
    /// `defer_batch_outcome` (never a silent drop), and the
    /// precharged-capacity assert follows (never an
    /// over-capacity table). The `try_reserve_exact` arm is
    /// allocation-failure-only, so direct injection is
    /// impossible: the controller accepts this pin plus the
    /// shared healthy-prepare path (every successful
    /// `prepare_joint_births` with births runs this allocation;
    /// e.g. `joint_loss_window_repeat_decision_observes_nothing`
    /// drives it directly) as the twin standard. Any reorder,
    /// retoken or removal fails loudly here.
    #[test]
    fn prepare_joint_births_pins_association_capacity_site() {
        let production = crate::test_support::split_sources::production(
            "src/discovery/inventory_coordinator/semantics/joint.rs",
        );
        let start = production
            .find("pub(crate) fn prepare_joint_births(")
            .expect("Births phase present");
        let end = production[start..]
            .find("pub(crate) fn joint_absence_parts(")
            .expect("next phase follows the Births phase");
        let body = &production[start..start + end];
        let bytes = body
            .find("allocation_bytes::<BirthAssociation>(count)")
            .expect("the association table is precharged");
        let reserved = body
            .find("reserve.reserve(bytes)")
            .expect("the reservation precedes the allocation");
        let table = body
            .find("association.try_reserve_exact(count)")
            .expect("the batch-wide association table is fallibly allocated");
        let deferred = body
            .find("\"joint_birth_deferred_association_capacity\"")
            .expect("the deferral token is pinned");
        let cause = body
            .find("\"joint_birth_association_capacity\"")
            .expect("the loss cause is pinned");
        let capped = body
            .find("association.capacity() <= count")
            .expect("the precharged-capacity assert follows");
        assert!(
            bytes < reserved && reserved < table,
            "precharge, reserve, then allocate"
        );
        assert!(
            table < deferred && deferred < cause && cause < capped,
            "a failed allocation defers with both tokens before the capacity assert"
        );
    }

    /// F4 unit twin: the peek mirrors the staging guard exactly — a
    /// custody-refused input is invisible to the peek (so the pre-grant
    /// disclosure cannot fire for it) and stages exactly its custody
    /// refusal, sealing no admission.
    #[test]
    fn stage_peek_skips_custody_refused_input() {
        use crate::discovery::caller_registry::instance_input::{
            AdmittedInstanceCall, InstanceKey, JointRegistrationWindow,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleKey};
        use crate::discovery::instances::InstanceId;
        use crate::semantics_edge::SemanticCall;
        use p11scope_ebpf_common::ImageIdentity;

        let domain = NativeDomainId::mint();
        let caller = CallerId(7);
        let key = InstanceKey::scripted(
            domain,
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
        );
        let input = AdmittedInstanceCall::scripted(
            key,
            caller,
            1,
            SemanticCall {
                function: "C_Initialize".into(),
                ..SemanticCall::default()
            },
        );
        let mut batch = PreparedSemanticBatch::new(
            domain,
            vec![PreparedAdmission::new((Some(caller), 1, Ok(input)))],
            Vec::new(),
            JointRegistrationWindow::scripted_empty(),
            PreparedH3 {
                negatives: Vec::new(),
                staged_positions: Vec::new(),
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
            },
        );
        batch.dispose_claims_s1();
        assert!(
            batch.stage_peek(|_| false).is_some(),
            "no pending exit: the peek stages the admission"
        );
        assert!(
            batch.stage_peek(|_| true).is_none(),
            "a pending exit hides the input from the peek, so no D1 gap can stage"
        );
        let mut registry = empty_registry();
        let mut seal_admission = None;
        assert!(batch.stage_next(&mut registry, &mut seal_admission, |_| true));
        assert!(seal_admission.is_none(), "a refusal seals no admission");
        registry.publish();
        let gaps: Vec<(String, String)> = registry
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        assert_eq!(
            gaps,
            vec![("semantic input refused".to_string(), "custody".to_string())],
            "exactly the custody refusal stages"
        );
    }

    /// Direct `stage_next` twin for the H3 disposal partition: a disposed
    /// count-only setup refusal keeps the shed floor (its position is
    /// already staged), every other refusal sheds its own position as a
    /// loss barrier, the lowest one wins, and each refusal still stages
    /// its named gap for its caller.
    #[test]
    fn stage_next_sheds_only_genuine_refusals() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::caller_registry::instance_input::{
            ConversionRefusal, JointRegistrationWindow,
        };

        fn batch(entries: &[(u64, ConversionRefusal)]) -> PreparedSemanticBatch {
            PreparedSemanticBatch::new(
                NativeDomainId::mint(),
                entries
                    .iter()
                    .map(|(token, refusal)| {
                        PreparedAdmission::new((Some(CallerId(7)), *token, Err(*refusal)))
                    })
                    .collect(),
                Vec::new(),
                JointRegistrationWindow::scripted_empty(),
                PreparedH3 {
                    negatives: Vec::new(),
                    staged_positions: Vec::new(),
                    awaiting_floor: None,
                    shed_floor: None,
                    exhausted: false,
                },
            )
        }
        /// (caller, subject, reason) of one staged gap.
        type StagedGap = (Option<CallerId>, String, String);
        fn staged(entries: &[(u64, ConversionRefusal)]) -> (Option<u64>, Vec<StagedGap>) {
            let mut batch = batch(entries);
            batch.dispose_claims_s1();
            let mut registry = empty_registry();
            let mut seal_admission = None;
            for _ in entries {
                assert!(batch.stage_next(&mut registry, &mut seal_admission, |_| false));
            }
            assert!(!batch.stage_next(&mut registry, &mut seal_admission, |_| false));
            assert!(seal_admission.is_none(), "refusals seal no admission");
            let gaps = registry
                .staged_gaps_for_test()
                .into_iter()
                .map(|gap| (gap.caller, gap.subject, gap.reason))
                .collect();
            (batch.into_h3().shed_floor, gaps)
        }
        let gap = |reason: &str| {
            (
                Some(CallerId(7)),
                "semantic input refused".to_string(),
                reason.to_string(),
            )
        };

        // Disposed entries alone: no loss barrier, still named.
        assert_eq!(
            staged(&[
                (5, ConversionRefusal::CountOnlyIrrelevant),
                (3, ConversionRefusal::CountOnlyIrrelevant),
            ]),
            (None, vec![gap("slot"), gap("slot")]),
            "a disposed count-only setup call keeps the shed floor"
        );
        // A genuine refusal sheds its own position; a lower disposed
        // position never lowers the floor.
        assert_eq!(
            staged(&[
                (5, ConversionRefusal::CountOnlyIrrelevant),
                (9, ConversionRefusal::Slot),
                (3, ConversionRefusal::CountOnlyIrrelevant),
            ]),
            (Some(9), vec![gap("slot"), gap("slot"), gap("slot")]),
            "only the genuine loss sets the floor"
        );
        // Several losses: the lowest position is the barrier.
        assert_eq!(
            staged(&[
                (12, ConversionRefusal::Coverage),
                (4, ConversionRefusal::Custody),
                (2, ConversionRefusal::CountOnlyIrrelevant),
            ]),
            (Some(4), vec![gap("coverage"), gap("custody"), gap("slot")]),
            "the lowest loss is the barrier"
        );
    }

    /// Re-offer outcomes count beside their gaps: an armed re-offer
    /// (the lane evicted and re-minted) and an exhausted one (the
    /// original refusal lands final) each increment exactly once.
    /// The pair explains at a glance whether deferred births retry
    /// or strand.
    #[test]
    fn birth_reoffer_outcomes_count_armed_and_exhausted() {
        use crate::attach::Scope;
        use crate::discovery::caller_registry::OsProcessSource;
        use crate::discovery::hooks::HookRegistry;

        let mut coordinator = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let image = p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        coordinator.note_birth_reoffer_armed();
        assert_eq!(
            coordinator.joint_birth_funnel().reoffer_armed,
            1,
            "an armed re-offer counts"
        );
        assert_eq!(
            coordinator.joint_birth_funnel().reoffer_exhausted,
            0,
            "nothing exhausted yet"
        );
        coordinator.disclose_birth_reoffer_exhausted(&BirthReoffer {
            caller: None,
            image,
            file: 3,
            reason: "joint_birth_no_admission".into(),
            transient_pressure: false,
        });
        let funnel = coordinator.joint_birth_funnel();
        assert_eq!(
            (funnel.reoffer_armed, funnel.reoffer_exhausted),
            (1, 1),
            "an exhausted re-offer counts beside its final gap"
        );
    }

    /// Birth pin: once a birth's governing admission resolves its
    /// proof, a predecessor's call defers the birth (with a re-offer)
    /// before any binding, reservation or native work, so the
    /// successor's birth never binds the dead key. The predicate itself
    /// is pinned by `joint_quarantine_end_birth_defers_on_a_predecessor_call`.
    #[test]
    fn birth_defers_on_a_predecessor_first_call() {
        let production = crate::test_support::split_sources::production(
            "src/discovery/inventory_coordinator/semantics/joint.rs",
        );
        let start = production
            .find("pub(crate) fn prepare_joint_births(")
            .expect("the birth step is present");
        let body = &production[start..];
        let proof = body
            .find("let proof = match batch.entries[entry].claim {")
            .expect("the governing proof resolves");
        let defer = proof
            + body[proof..]
                .find("if batch.entries[entry].defers_birth(adapter) {")
                .expect("a predecessor's call defers the birth");
        let named = defer
            + body[defer..]
                .find("BirthRefusal::PredecessorFirst")
                .expect("the deferral is named");
        let reoffered = named
            + body[named..]
                .find("association[first].deferred = Some(")
                .expect("the deferral re-offers");
        let binding = proof
            + body[proof..]
                .find("self.semantic_bindings.get(input.journal_binding().3)")
                .expect("the binding lookup follows");
        assert!(
            defer < named && named < reoffered && reoffered < binding,
            "a predecessor's call defers the birth before any binding work"
        );
    }

    /// r17: 60 consecutive loss-passes emit a cadence row naming the
    /// window's real causes; the 61st starts a fresh window.
    #[test]
    fn loss_window_rows_every_sixty_loss_passes() {
        let mut window = JointLossWindow::default();
        let pred = "joint_birth_predecessor_first".to_string();
        let cap = "joint_birth_registration_Capacity".to_string();
        for pass in 1..LOSS_WINDOW_ROW_EVERY {
            assert!(
                window.observe(0, 2, &[pred.clone(), cap.clone()]).is_none(),
                "pass {pass}: silent accumulation"
            );
        }
        let row = window
            .observe(0, 2, &[pred.clone(), cap.clone()])
            .expect("pass 60 rows");
        assert!(
            row.reason.contains("predecessor_Capacity"),
            "honest cause tokens: {}",
            row.reason
        );
        assert!(row.reason.contains("w=1"), "first window: {}", row.reason);
        assert!(row.reason.contains("n=120"), "flow count: {}", row.reason);
        assert!(
            window.observe(0, 1, std::slice::from_ref(&pred)).is_none(),
            "fresh window accumulates again"
        );
    }

    /// r17: a short outage flushes one row when it ends (install or
    /// clean pass), so sparse loss is named too — never only the
    /// 60-cadence.
    #[test]
    fn loss_window_flushes_short_outages_on_end() {
        let mut window = JointLossWindow::default();
        let taint = "joint_birth_claim_ImageTainted".to_string();
        assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
        assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
        let row = window.observe(1, 0, &[]).expect("install flushes");
        assert!(row.reason.contains("Tainted"), "cause kept: {}", row.reason);
        assert!(row.reason.contains("w=1"), "{}", row.reason);
        assert!(row.reason.contains("n=2"), "{}", row.reason);
        assert!(
            window.observe(1, 0, &[]).is_none(),
            "nothing pending rows nothing"
        );
        assert!(window.observe(0, 1, std::slice::from_ref(&taint)).is_none());
        let row = window.observe(0, 0, &[]).expect("clean pass flushes");
        assert!(
            row.reason.contains("n=1"),
            "singleton named: {}",
            row.reason
        );
    }

    /// r17: mixed passes (installs AND refusals) flush the pending
    /// outage, then start a fresh one with the current refusals.
    #[test]
    fn loss_window_mixed_pass_flushes_then_restarts() {
        let mut window = JointLossWindow::default();
        let pred = "joint_birth_predecessor_first".to_string();
        let cap = "joint_birth_registration_Capacity".to_string();
        assert!(window.observe(0, 1, std::slice::from_ref(&pred)).is_none());
        assert!(window.observe(0, 1, std::slice::from_ref(&pred)).is_none());
        let row = window
            .observe(1, 1, std::slice::from_ref(&cap))
            .expect("mixed pass flushes pending");
        assert!(row.reason.contains("predecessor"), "{}", row.reason);
        assert!(!row.reason.contains("Capacity"), "{}", row.reason);
        assert!(row.reason.contains("n=2"), "{}", row.reason);
        let row = window.observe(0, 0, &[]).expect("fresh outage flushes");
        assert!(row.reason.contains("Capacity"), "{}", row.reason);
        assert!(!row.reason.contains("predecessor"), "{}", row.reason);
        assert!(row.reason.contains("w=2"), "second window: {}", row.reason);
    }

    /// r17: windows whose causes lack oracle vocabulary still row
    /// (typed `other`), so the stretch is timestamped even when
    /// its causes need the extended vocabulary.
    #[test]
    fn loss_window_other_causes_still_row() {
        let mut window = JointLossWindow::default();
        let nadm = "joint_birth_no_admission".to_string();
        assert!(window.observe(0, 1, std::slice::from_ref(&nadm)).is_none());
        let row = window.observe(0, 0, &[]).expect("flush rows");
        assert!(row.reason.contains("other"), "{}", row.reason);
        assert!(row.reason.contains("n=1"), "{}", row.reason);
    }

    /// Every capacity-class spelling rows as Capacity: the
    /// `Capacity` token, the lowercase `capacity` spellings, and
    /// `Storage`. Exhaustion spellings stay `other` (future
    /// vocabulary work, not this fix).
    #[test]
    fn loss_window_capacity_family_rows_capacity() {
        for cause in [
            "joint_birth_registration_Capacity",
            "joint_birth_install_Capacity",
            "semantic_resource_capacity",
            "joint_birth_association_capacity",
            "joint_birth_registration_Storage",
            "joint_birth_install_Storage",
        ] {
            let mut window = JointLossWindow::default();
            assert!(
                window.observe(0, 1, &[cause.to_string()]).is_none(),
                "{cause} accumulates"
            );
            let row = window.observe(1, 0, &[]).expect("mixed closes");
            assert!(
                row.reason.contains("Capacity") && !row.reason.contains("other"),
                "{cause} rows as Capacity: {}",
                row.reason
            );
        }
        for cause in [
            "joint_birth_claim_KeysExhausted",
            "joint_birth_claim_ClaimsExhausted",
        ] {
            let mut window = JointLossWindow::default();
            assert!(window.observe(0, 1, &[cause.to_string()]).is_none());
            let row = window.observe(1, 0, &[]).expect("mixed closes");
            assert!(
                row.reason.contains("other"),
                "{cause} stays other: {}",
                row.reason
            );
        }
    }

    /// The single accounting point is pinned: exactly one
    /// `observe_births_pass_outcome` call in production, inside
    /// `decide_joint_births` (Ok exits and terminal refusals state
    /// their accounting in the disposition; owner refusals
    /// re-raise). A new observe call anywhere else fails here
    /// first. The three deferral exits still share one outcome
    /// builder, and exactly one disposition carries no accounting
    /// (the already-decided repeat, which is not a pass): a
    /// second `pass: None` is a silent exit and fails here.
    #[test]
    fn births_epilogue_call_sites_are_pinned() {
        let production = crate::test_support::split_sources::production(
            "src/discovery/inventory_coordinator/semantics/joint.rs",
        );
        let calls = production
            .matches("Self::observe_births_pass_outcome(")
            .count();
        assert_eq!(calls, 1, "one accounting point, found {calls}");
        let wrapper = production
            .find("pub(crate) fn decide_joint_births(")
            .expect("the wrapper is present");
        let after = &production[wrapper..];
        let end = after
            .find("\n    pub(crate) fn disclose_birth_reoffer_exhausted(")
            .expect("the next method follows the wrapper");
        let body = &after[..end];
        assert!(
            body.contains("Self::observe_births_pass_outcome("),
            "the accounting point sits inside the wrapper"
        );
        assert_eq!(
            production
                .matches("fn observe_births_pass_outcome(")
                .count(),
            1,
            "one epilogue definition"
        );
        let defer_calls = production.matches("Self::defer_batch_outcome(").count();
        assert_eq!(defer_calls, 3, "three deferral exits, found {defer_calls}");
        let nones = production.matches("pass: None").count();
        assert_eq!(
            nones, 1,
            "one non-pass disposition (the repeat), found {nones}"
        );
    }

    /// Marks-counter pin: the staging disposition's diagnostic
    /// counter counts only dispositions whose `consume_for` reports
    /// a committed mark. A released-tainted disposition consumes
    /// without marking, so its report must leave the counter
    /// unchanged — the increment stays gated on the report.
    #[test]
    fn staging_marks_counter_counts_only_reported_marks() {
        let production = crate::test_support::split_sources::production(
            "src/discovery/inventory_coordinator/semantics/joint.rs",
        );
        let start = production
            .find("pub(crate) fn stage_next_prepared_admission_with_disposition(")
            .expect("the staging disposition step is present");
        let end = production[start..]
            .find("pub(crate) fn finish_prepared_semantic_batch(")
            .expect("the next step follows the staging disposition step");
        let body = &production[start..start + end];
        let report = body
            .find("let marked = ingested")
            .expect("the disposition's mark report is bound");
        let gate = report
            + body[report..]
                .find("if marked {")
                .expect("the report gates the counter");
        let counted = gate
            + body[gate..]
                .find("self.joint_subject_marks = self.joint_subject_marks.saturating_add(1);")
                .expect("the counter increment follows its gate");
        assert!(
            report < gate && gate < counted,
            "the marks counter counts only dispositions that reported a mark"
        );
    }

    /// Batch-wide deferral re-offers an upgrade-eligible S1Only birth:
    /// the key's held grant flips `held_feed_is_not_s1only` to true
    /// (the grant exception), but the per-key path would NOT call it
    /// a healthy duplicate (`is_healthy_duplicate` also requires
    /// `!joint_upgrade_eligible`), so skipping it strands the birth
    /// silently. A genuinely Joint-held key still skips: its healthy
    /// duplicate is final. The re-offer set is the exact typed
    /// record: the upgrade key present, the Joint key absent.
    #[test]
    fn batch_deferral_reoffers_upgrade_eligible_s1only_birth() {
        use crate::discovery::caller_registry::instance_input::{
            AdmittedInstance, AdmittedInstanceCall, InstanceKey, RegistryInstanceId,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleKey};
        use crate::discovery::identity::PinnedObjectId;
        use crate::discovery::identity::test_fixture;
        use crate::discovery::instances::InstanceId;
        use crate::semantic_capture::{CurrentPartitionReceipt, Endpoint};
        use crate::semantics_edge::SemanticCall;
        use crate::semantics_key_use::FeedMode;
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;
        use crate::semantics_objects::journal::tests::AttestationFixture;
        use crate::semantics_objects::journal::{
            BirthKind, BootstrapReceipt, JournalAdapter, JournalBirthCut, JournalLimits,
            SessionClosureGrant,
        };
        use p11scope_ebpf_common::ImageIdentity;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        const MECHANISM: u64 = 0x40;
        const RV_OK: u64 = 0;

        fn facts() -> SemanticCall {
            use p11scope_ebpf_common::capture;
            SemanticCall {
                function: "C_Sign".into(),
                rv: RV_OK,
                session: 7,
                mechanism: MECHANISM,
                capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
                ..SemanticCall::default()
            }
        }

        fn grant() -> BootstrapReceipt {
            let mut fixture = AttestationFixture::new(ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            });
            let mut adapter = JournalAdapter::new(JournalLimits::policy());
            let closure = SessionClosureGrant::observe(fixture.attachment());
            let _ = adapter.install_closure_grant(&closure);
            let admitted = fixture.admit_function("C_SignInit");
            let proof = adapter.attest_key(&admitted).expect("key attests");
            BootstrapReceipt::scripted(
                proof,
                BirthKind::ExecMarker,
                0,
                fixture.attachment().generation(),
            )
        }

        let domain = NativeDomainId::mint();
        let caller = CallerId(7);
        let module = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let mut registry = empty_registry();
        registry.note_journal_linked(true);
        registry.scripted_module_edge(module.clone(), caller);

        // The bug scene: registered S1Only (its sighting pass carried
        // no birth), then its first call's grant arrives late. The
        // grant exception flips the held probe, but the key stays
        // upgrade-eligible, so the per-key path would proceed.
        let upgrade_image = ImageIdentity {
            task_cookie: 101,
            exec_id: 1,
        };
        let upgrade_router = InstanceId::from_raw(1);
        let upgrade_key =
            InstanceKey::scripted(domain, upgrade_image, upgrade_router, module.clone());
        registry.note_instance(AdmittedInstance::scripted(upgrade_key.clone(), caller));
        registry.publish();
        assert_eq!(
            registry.feed_mode_for_test(RegistryInstanceId::from_raw(0)),
            Some(FeedMode::S1Only),
            "sighted without a birth"
        );
        assert!(
            registry.install_joint_receipt(upgrade_key.clone(), grant()),
            "the late grant installs"
        );
        let upgrade_input = AdmittedInstanceCall::scripted(upgrade_key.clone(), caller, 1, facts());
        assert!(
            registry.held_feed_is_not_s1only(&upgrade_input),
            "the held grant flips the S1Only read (the trap)"
        );

        // The healthy twin: grant first, then registration drains Joint.
        let joint_image = ImageIdentity {
            task_cookie: 102,
            exec_id: 1,
        };
        let joint_router = InstanceId::from_raw(2);
        let joint_key = InstanceKey::scripted(domain, joint_image, joint_router, module);
        assert!(
            registry.install_joint_receipt(joint_key.clone(), grant()),
            "the twin grant installs"
        );
        registry.note_instance(AdmittedInstance::scripted(joint_key.clone(), caller));
        registry.publish();
        assert_eq!(
            registry.feed_mode_for_test(RegistryInstanceId::from_raw(1)),
            Some(FeedMode::Joint),
            "drained with a receipt on a linked journal"
        );
        let joint_input = AdmittedInstanceCall::scripted(joint_key, caller, 2, facts());
        assert!(
            registry.held_feed_is_not_s1only(&joint_input),
            "a Joint-held key reads held"
        );

        // One birth-bearing receipt per key plus its matching entry.
        let pins = test_fixture::real_scan_pin(
            &std::env::current_exe().unwrap(),
            None,
            1,
            "held-test-image",
        );
        let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
        let receipt = |image: ImageIdentity, router: InstanceId, file: u32, quantum: u64| {
            let mut receipt = CurrentPartitionReceipt::scripted(
                domain,
                image,
                Arc::new(crate::process::PidPin::test_proc_only(4321)),
                Endpoint {
                    object: PinnedObjectId(0),
                    file_slot: file,
                    offset: 0x1200,
                },
                0,
                watched.share(),
                crate::attach::image_query::CompleteEpochs {
                    local: 0,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                0,
                Instant::now() + Duration::from_secs(60),
                vec![router],
            );
            receipt.attach_birth_for_test(
                1,
                JournalBirthCut::for_test(domain, 1, 1),
                RawQuantumIdentity::for_test(quantum),
            );
            receipt
        };
        let batch = PreparedSemanticBatch::new(
            domain,
            vec![
                PreparedAdmission::new((Some(caller), 1, Ok(upgrade_input))),
                PreparedAdmission::new((Some(caller), 2, Ok(joint_input))),
            ],
            vec![
                receipt(upgrade_image, upgrade_router, 3, 11),
                receipt(joint_image, joint_router, 5, 12),
            ],
            crate::discovery::caller_registry::instance_input::JointRegistrationWindow::scripted_empty(),
            PreparedH3 {
                negatives: Vec::new(),
                staged_positions: Vec::new(),
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
            },
        );
        assert_eq!(
            birth_reoffer_keys(&registry, &batch),
            vec![(upgrade_image, 3)],
            "the upgrade-eligible birth re-offers; the Joint duplicate stays final"
        );
    }

    /// D3: the entry-binding index keys every usable input by its
    /// journal binding, keeps duplicate bindings as multi-entry
    /// buckets in entry order (the old scan evaluated each), and
    /// skips refused/missing inputs exactly as the scan did.
    #[test]
    fn batch_entry_binding_index_keeps_every_input() {
        use crate::discovery::caller_registry::instance_input::{
            AdmittedInstanceCall, ConversionRefusal, InstanceKey,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleKey};
        use crate::discovery::instances::InstanceId;
        use crate::semantics_edge::SemanticCall;
        use p11scope_ebpf_common::ImageIdentity;

        let domain = NativeDomainId::mint();
        let caller = CallerId(7);
        let module = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let image_a = ImageIdentity {
            task_cookie: 101,
            exec_id: 1,
        };
        let image_b = ImageIdentity {
            task_cookie: 102,
            exec_id: 1,
        };
        let key_a = InstanceKey::scripted(domain, image_a, InstanceId::from_raw(1), module.clone());
        let key_b = InstanceKey::scripted(domain, image_b, InstanceId::from_raw(2), module);
        let input = |key: InstanceKey, ordinal: u64| {
            AdmittedInstanceCall::scripted(key, caller, ordinal, SemanticCall::default())
        };
        let batch = PreparedSemanticBatch::new(
            domain,
            vec![
                PreparedAdmission::new((Some(caller), 1, Ok(input(key_a.clone(), 1)))),
                // Duplicate binding, later entry: the bucket keeps
                // both in entry order.
                PreparedAdmission::new((Some(caller), 2, Ok(input(key_a.clone(), 2)))),
                PreparedAdmission::new((Some(caller), 3, Ok(input(key_b.clone(), 3)))),
                // Refused and missing inputs stay out of the index.
                PreparedAdmission::new((Some(caller), 4, Err(ConversionRefusal::Slot))),
                PreparedAdmission {
                    caller: Some(caller),
                    token: 5,
                    input: None,
                    claim: None,
                },
            ],
            Vec::new(),
            crate::discovery::caller_registry::instance_input::JointRegistrationWindow::scripted_empty(),
            PreparedH3 {
                negatives: Vec::new(),
                staged_positions: Vec::new(),
                awaiting_floor: None,
                shed_floor: None,
                exhausted: false,
            },
        );
        let index = index_batch_entries(&batch);
        assert_eq!(index.len(), 2, "two bindings index; refused/missing skip");
        let bucket_a = index
            .get(&(domain, 101, 1, InstanceId::from_raw(1)))
            .expect("binding A indexes");
        assert_eq!(
            bucket_a.len(),
            2,
            "the duplicate binding keeps both entries"
        );
        let entry_input = |n: usize| {
            batch.entries[n]
                .input
                .as_ref()
                .expect("scripted input")
                .as_ref()
                .expect("usable input")
        };
        assert!(
            std::ptr::eq(bucket_a[0], entry_input(0)),
            "bucket order is entry order (first)"
        );
        assert!(
            std::ptr::eq(bucket_a[1], entry_input(1)),
            "bucket order is entry order (second)"
        );
        let bucket_b = index
            .get(&(domain, 102, 1, InstanceId::from_raw(2)))
            .expect("binding B indexes");
        assert_eq!(bucket_b.len(), 1, "the single binding holds one entry");
    }
}
