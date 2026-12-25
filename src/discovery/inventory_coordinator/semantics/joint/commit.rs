//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

owned_state! {
    /// The joint publication waiting for its commit.
    pub(crate) struct JointCommit {
        /// Joint-seal outcomes by progress kind (diagnostics, disclosed
        /// beside the stop line while stage timings are requested).
        seal_diagnosis: semantics::SealDiagnosis,
        joint_publication: Option<PendingJointPublication>,
        #[cfg(test)]
        refuse_joint_finish_publication_once: bool,
    }
}

impl JointCommit {
    pub(crate) fn new() -> Self {
        Self {
            seal_diagnosis: semantics::SealDiagnosis::default(),
            joint_publication: None,
            #[cfg(test)]
            refuse_joint_finish_publication_once: false,
        }
    }

    /// Joint seals by how far each got.
    pub(crate) fn seal_outcomes(&self) -> SealDiagnosis {
        self.seal_diagnosis
    }

    pub(crate) fn pending(&self) -> Option<&PendingJointPublication> {
        self.joint_publication.as_ref()
    }

    pub(crate) fn take_pending(&mut self) -> Option<PendingJointPublication> {
        self.joint_publication.take()
    }
}

/// Stack-only borrows of the same original service inputs. Erasing the I/O
/// leaf here keeps the ordinary and Joint callers on commit_batch_inner.
pub(in crate::discovery::engine::inventory_coordinator) struct JointCommitInput<'a> {
    continuation: JointContinuationInput<'a>,
    pub(super) producers: &'a SessionDrainProducers,
    pub(super) frame: &'a mut Option<IngestedJointQuantum>,
    births: &'a mut dyn JointBirthEvidenceSource,
    fault: &'a dyn FaultEpoch,
    pub(super) remaining: &'a mut usize,
    /// When the poll that lends `remaining` ends.
    deadline: Instant,
    pub(super) finish: Option<FinishCommitOutput<'a>>,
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

pub(super) struct FinishCommitOutput<'a> {
    pub(super) disposed: &'a mut Option<DisposedJointQuantum>,
    pub(super) completed: &'a mut Option<CompletedJointFinish>,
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

pub(super) enum JointContinuationInput<'a> {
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

pub(super) struct BorrowedBirths<'a>(&'a mut dyn JointBirthEvidenceSource);

impl JointBirthEvidenceSource for BorrowedBirths<'_> {
    fn take_for(
        &mut self,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        binding: &SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        self.0.take_for(target, binding, cut)
    }

    fn read_pass_over(&self) -> bool {
        self.0.read_pass_over()
    }
}

pub(super) struct BorrowedFault<'a>(&'a dyn FaultEpoch);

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
            if self.joint_commit.joint_publication.is_none() {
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
        self.joint_commit.joint_publication = Some(PendingJointPublication {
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
                deadline: crate::clock::now(),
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
        deadline: Instant,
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
                deadline,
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
        budget: &mut crate::inventory_semantics::JointWorkBudget,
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
                remaining: &mut budget.remaining_actions,
                deadline: budget.deadline,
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
                .joint_commit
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
        self.joint_commit
            .joint_publication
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
            deadline,
            mut finish,
        } = input;
        if self
            .joint_commit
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
        if self.joint_commit.joint_publication.is_none() || !self.registry.publication_pending() {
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
        // A seal looks through the staged rows one bounded slice at a time. An
        // unfinished look costs no action, so it goes on while the poll has
        // time, with no more slices than the poll has actions.
        let mut more_slices = remaining.saturating_sub(1);
        // A seal reads its process. The reads of a pass share its time, so
        // the frame waits for the next pass once that is used up.
        while *remaining != 0 && !births.read_pass_over() {
            let before = *remaining;
            // Seal and delivery take separate port scopes (ports are
            // re-created per scope elsewhere too) so the seal outcome
            // records its diagnostic before any refusal propagates.
            // The credited entries fund each call's barrier scan from
            // its own 64-unit slice (INV-2 credit) while every step
            // (advance, effect, visit) draws from this shared action
            // pool exactly as before per-row metering; an unfinished
            // scan resumes on the next call's slice.
            let mut seal_scan = crate::semantics_objects::journal::SEAL_CREDIT_UNITS;
            let mut deliver_scan = crate::semantics_objects::journal::SEAL_CREDIT_UNITS;
            let outcome = {
                let mut ports = self
                    .joint_frame_ports(producers)
                    .map_err(|reason| anyhow::anyhow!("Joint service ports refused: {reason:?}"))?;
                let held = frame.as_mut().expect("same original service frame");
                held.seal_next_credited(&mut ports, &mut births, &fault, &mut seal_scan, remaining)
            };
            self.joint_commit.seal_diagnosis.record(&outcome);
            outcome.map_err(|reason| anyhow::anyhow!("Joint seal refused: {reason:?}"))?;
            {
                let mut ports = self
                    .joint_frame_ports(producers)
                    .map_err(|reason| anyhow::anyhow!("Joint service ports refused: {reason:?}"))?;
                let held = frame.as_mut().expect("same original service frame");
                // Stack-local: the ports borrow the coordinator while the
                // slice records, so the run total folds in after they drop.
                let mut deliver = DeliverDiagnosis::default();
                held.deliver_next_credited(&mut ports, &mut deliver_scan, remaining, &mut deliver)
                    .map_err(|reason| anyhow::anyhow!("Joint delivery refused: {reason:?}"))?;
                self.joint_commit.seal_diagnosis.deliver.absorb(&deliver);
            }
            if let Some(disposed) =
                self.finish_joint_frame_if_ready(frame, producers, &continuation)?
            {
                return self.complete_joint_output(disposed, finish.as_mut(), producers);
            }
            if *remaining == before {
                let unfinished_look = seal_scan == 0 || deliver_scan == 0;
                if !unfinished_look || more_slices == 0 || crate::clock::now() >= deadline {
                    break; // Same-frontier retry or real future-input dependency.
                }
                more_slices -= 1;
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
            .joint_commit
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
            if self.joint_commit.refuse_joint_finish_publication_once {
                self.joint_commit.refuse_joint_finish_publication_once = false;
                bail!("the actual final publication receiver refused once");
            }
        } else if completed.is_some() {
            bail!("no original Stop association");
        }
        let applied = self
            .registry
            .finish_joint_publication(&mut self.joint_capture, original)?;
        let pending = self
            .joint_commit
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
