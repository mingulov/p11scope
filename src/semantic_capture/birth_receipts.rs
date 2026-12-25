//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

use crate::discovery::caller_registry::ExeIdentity;

/// Current registration authority is separate from historical Joined calls.
/// Only the synchronous accepted scan path may mint this move-only receipt.
pub(crate) struct CurrentPartitionReceipt {
    pub(super) domain: NativeDomainId,
    pub(super) image: ImageIdentity,
    pub(super) program: Option<ExeIdentity>,
    pub(super) pin: Arc<PidPin>,
    pub(super) endpoint: Endpoint,
    pub(super) attachment_slot: u32,
    pub(super) watched: RetainedInventoryTarget,
    pub(super) epochs: CompleteEpochs,
    pub(super) fence: u64,
    pub(super) ids: Vec<InstanceId>,
    pub(super) birth: Option<(
        u64,
        JournalBirthCut,
        crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    )>,
    /// The birth rides a continued observation of a key sighted `New`
    /// whose retry has not ended: no routed call yet, or the quantum of
    /// its first one (not a `New` or `AdmittedFirst` mint).
    pub(super) birth_retry: bool,
}

impl CurrentPartitionReceipt {
    /// Tests-only receipt: merge tests script receipt plumbing (order,
    /// bounds) that only the synchronous accepted scan path mints.
    /// Production construction stays move-only.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        image: ImageIdentity,
        pin: Arc<PidPin>,
        endpoint: Endpoint,
        attachment_slot: u32,
        watched: RetainedInventoryTarget,
        epochs: CompleteEpochs,
        fence: u64,
        ids: Vec<InstanceId>,
    ) -> Self {
        Self {
            domain,
            image,
            program: crate::discovery::caller_registry::read_exe_image(pin.pid()),
            pin,
            endpoint,
            attachment_slot,
            watched,
            epochs,
            fence,
            ids,
            birth: None,
            birth_retry: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_program(
        mut self,
        program: crate::discovery::caller_registry::ExeIdentity,
    ) -> Self {
        self.program = Some(program);
        self
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    /// The program file of this image, as its scan read it.
    pub(crate) fn program(&self) -> Option<&ExeIdentity> {
        self.program.as_ref()
    }
    pub(crate) fn endpoint(&self) -> Endpoint {
        self.endpoint
    }
    pub(crate) fn instances(&self) -> &[InstanceId] {
        &self.ids
    }
    pub(crate) fn original_pin(&self) -> &Arc<PidPin> {
        &self.pin
    }
    pub(crate) fn attachment_slot(&self) -> u32 {
        self.attachment_slot
    }
    /// The actual watched file retained by the accepted owner scan. This
    /// accessor transfers no construction or renewal authority.
    pub(crate) fn watched(&self) -> &RetainedInventoryTarget {
        &self.watched
    }
    /// Nested allocations owned by this receipt. Its inline holder and
    /// shared file/export Arcs are accounted for by their existing owners.
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        let capacity = self.ids.capacity();
        // Held only for a program whose file is refused.
        let program = self
            .program
            .as_ref()
            .and_then(|exe| exe.path.as_ref())
            .map_or(0, |path| {
                path.capacity() + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
            });
        capacity
            .checked_mul(std::mem::size_of::<InstanceId>())?
            .checked_add(if capacity == 0 {
                0
            } else {
                crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
            })?
            .checked_add(program)?
            .checked_add(self.watched.retained_copy_allocation_charge()?)
    }

    /// Read-only association with this accepted original New. Presence alone
    /// grants nothing: native consumption still validates the real partition.
    pub(crate) fn birth_quantum(
        &self,
    ) -> Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity> {
        self.birth.as_ref().map(|(_, _, quantum)| *quantum)
    }

    /// Test-only: this receipt's birth tuple, if the scan offered one.
    /// The quarantine-end birth twin steals a real offer's capture and
    /// cut and re-quantums it onto its own batch (quantum-scoping stays
    /// pinned by the birth-reservation twins).
    #[cfg(test)]
    pub(crate) fn birth_for_test(
        &self,
    ) -> Option<(
        u64,
        crate::semantics_objects::journal::JournalBirthCut,
        crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    )> {
        self.birth.clone()
    }

    /// Test-only: set this receipt's birth offer. The quarantine-end
    /// birth twin poses the offer a reseed retry would mint (its
    /// binding already ended that retry with real routed calls); the
    /// deferral and install paths under test stay shipped code.
    #[cfg(test)]
    pub(crate) fn pose_birth_for_test(
        &mut self,
        birth: (
            u64,
            crate::semantics_objects::journal::JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        ),
    ) {
        self.birth = Some(birth);
    }

    /// Whether this receipt's birth is a sighting retry: a pass without
    /// the key's admission repeats a condition its `New` already
    /// disclosed, so it adds no refusal of its own.
    pub(crate) fn birth_retry(&self) -> bool {
        self.birth_retry && self.birth.is_some()
    }

    /// Test-only birth attachment: deferral twins need a
    /// birth-bearing receipt, which only the synchronous accepted
    /// scan path mints in production. The cut is never examined by
    /// the deferral path (only the quantum's presence matters).
    #[cfg(test)]
    pub(crate) fn attach_birth_for_test(
        &mut self,
        identity: u64,
        cut: JournalBirthCut,
        quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    ) {
        self.birth = Some((identity, cut, quantum));
    }

    pub(super) fn matches_admitted_partition(
        &self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> bool {
        let (domain, image, router, _) = input.journal_binding();
        domain == self.domain && image == self.image && self.ids.contains(&router)
    }

    /// This receipt's birth is decided: it offers none any more.
    pub(crate) fn end_birth_offer(&mut self) {
        self.birth = None;
    }

    pub(crate) fn matches_birth_admission(
        &self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        proof: &JournalDomainProof,
    ) -> bool {
        self.matches_admitted_partition(input)
            && proof.matches_admitted(input)
            && self.birth_quantum().is_some_and(|quantum| {
                input
                    .collected_origin()
                    .is_some_and(|origin| origin.in_quantum(quantum))
            })
            && binding.domain() == self.domain
            && binding.image() == self.image
            && binding.caller() == input.journal_binding().3
            && binding.scope_current()
            && Arc::ptr_eq(&binding.pin(), &self.pin)
            && binding
                .provider_for_endpoint(self.endpoint)
                .is_some_and(|provider| provider.module() == input.provider_module())
    }
    #[allow(clippy::result_large_err)] // Refusal returns the original receipt without allocating or discarding its custody.
    pub(crate) fn into_birth_candidate(mut self) -> Result<H0BirthCandidate, Self> {
        let Some((capture, cut, quantum)) = self.birth.take() else {
            return Err(self);
        };
        Ok(H0BirthCandidate {
            receipt: self,
            capture,
            cut,
            quantum,
        })
    }
}

/// Moves the existing bounded H0 receipt; no duplicate partition or queue.
pub(crate) struct H0BirthCandidate {
    pub(super) receipt: CurrentPartitionReceipt,
    pub(super) capture: u64,
    pub(super) cut: JournalBirthCut,
    pub(super) quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
}

impl H0BirthCandidate {
    /// The receipt this candidate came from, still offering its birth.
    pub(crate) fn into_receipt(mut self) -> CurrentPartitionReceipt {
        self.receipt.birth = Some((self.capture, self.cut, self.quantum));
        self.receipt
    }
}

/// One birth on its way to a decision. A check that was cut short leaves
/// the candidate (and the absence it came with) in here, so the same birth
/// can be checked again; a decided one is gone.
pub(crate) struct BirthOffer {
    pub(crate) candidate: Option<H0BirthCandidate>,
    pub(crate) absence: Option<CommittedAbsenceBirth>,
    /// Whether its process was looked at in this pass. False when the time
    /// of the pass was already used up by the births before it.
    pub(crate) read: bool,
}

impl BirthOffer {
    pub(crate) fn new(candidate: H0BirthCandidate) -> Self {
        Self {
            candidate: Some(candidate),
            absence: None,
            read: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn take(&mut self) -> H0BirthCandidate {
        self.candidate.take().expect("the offer is undecided")
    }
}

pub(crate) struct CommittedAbsenceBirth {
    pub(super) proof: crate::attach::image_query::ImageAbsenceProof,
    pub(super) pin: Arc<PidPin>,
    pub(super) watched: RetainedInventoryTarget,
    pub(super) capture: u64,
    pub(super) cut: JournalBirthCut,
}

impl CommittedAbsenceBirth {
    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        self.watched.retained_copy_allocation_charge()
    }

    pub(crate) fn matches_binding_target(
        &self,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        pins: &crate::discovery::identity::PinnedObjects,
        object: PinnedObjectId,
    ) -> bool {
        self.proof.domain() == binding.domain()
            && self.proof.image() == binding.image()
            && Arc::ptr_eq(&self.pin, &binding.pin())
            && self.watched.same_object_as(pins, object)
    }

    /// Select the original negative without classifying its freshness. A
    /// stale fence/epoch/closure must reach finish_birth and fail permanently,
    /// rather than silently falling back to a different birth kind.
    pub(crate) fn matches_current(&self, current: &CurrentPartitionReceipt) -> bool {
        current
            .birth
            .as_ref()
            .is_some_and(|(capture, _, _)| *capture == self.capture)
            && self.proof.domain() == current.domain
            && self.proof.image() == current.image
            && self.proof.file_slot() == current.endpoint.file_slot
            && Arc::ptr_eq(&self.pin, &current.pin)
            && Arc::ptr_eq(
                &self.watched.retirement_lease(),
                &current.watched.retirement_lease(),
            )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)] // Read the exact original subject; no scalar minting port.
    pub(crate) fn matches_origin(
        &self,
        capture: &SemanticCapture,
        producers: &crate::attach::SessionDrainProducers,
        image: ImageIdentity,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        attached: &crate::attach::AttachedSemanticSet,
        adapter: &JournalAdapter,
    ) -> bool {
        self.capture == capture.identity
            && self.proof.domain() == capture.router.domain()
            && self.proof.domain() == producers.native_domain()
            && self.proof.image() == image
            && self.proof.file_slot() == endpoint.file_slot
            && Arc::ptr_eq(&self.pin, pin)
            && capture.tasks.get(image.task_cookie).is_some_and(|binding| {
                binding.current && binding.image == image && Arc::ptr_eq(&binding.pin, pin)
            })
            && self.proof.attach_generation() == attached.generation()
            && attached.domain() == self.proof.domain()
            && self.proof.fence() == capture.router.fence()
            && self.watched.check_unchanged() == Ok(true)
            && adapter.retains_producers(producers)
            && adapter.quiet_sighting_at(image, &self.cut)
    }
}

/// One-shot authorization minted only after the original H0 candidate, its
/// admission and any required committed absence have been checked together.
/// Native freshness observations cannot construct this subject-bound value.
pub(crate) struct ValidatedH0Birth {
    pub(super) proof: JournalDomainProof,
    pub(super) birth: BirthKind,
    pub(super) cut: JournalBirthCut,
    pub(super) closure_generation: u64,
    pub(super) evidence: crate::semantics_objects::journal::SessionBirthEvidence,
}

impl ValidatedH0Birth {
    pub(crate) fn into_parts(
        self,
    ) -> (
        JournalDomainProof,
        BirthKind,
        JournalBirthCut,
        u64,
        crate::semantics_objects::journal::SessionBirthEvidence,
    ) {
        (
            self.proof,
            self.birth,
            self.cut,
            self.closure_generation,
            self.evidence,
        )
    }
}

impl H0BirthCandidate {
    /// Whether the held pin proves that the candidate's own process ended.
    pub(super) fn process_ended(&self) -> bool {
        matches!(self.receipt.pin.life(), crate::process::Life::Ended(proof) if proof.by_pidfd())
    }
}

pub(crate) struct RetainedBirthWitness {
    pub(super) candidate: H0BirthCandidate,
    pub(super) admission: crate::attach::BirthAdmissionBinding,
    pub(super) original: CollectedCallOrigin,
    pub(super) receipt: BootstrapReceipt,
    /// The last complete live read, for seals after the process ends.
    pub(super) last_live: std::cell::Cell<LastLiveBirth>,
}

/// A birth proof read while the process lived, and how far it reaches.
/// Records up to `through` had left the ring before the read, so the
/// process made those calls before it. What the process did afterwards
/// cannot change them. Later calls are covered only when `losses`, counted
/// before the read, has not moved by the time the process ended: every call
/// the kernel side loses is counted there, and a loss is the only thing that
/// could have changed the proof (the process's own row ends with it).
#[derive(Clone, Copy)]
pub(super) struct LastLiveBirth {
    pub(super) evidence: crate::semantics_objects::journal::SessionBirthEvidence,
    pub(super) through: crate::semantics_objects::journal::ConsumptionOrdinal,
    /// `None` when a lost call would leave no count.
    pub(super) losses: Option<u64>,
}

impl RetainedBirthWitness {
    pub(crate) fn receipt(&self) -> &BootstrapReceipt {
        &self.receipt
    }

    pub(crate) fn owned_storage_bytes(&self) -> Option<usize> {
        self.candidate.receipt.owned_storage_bytes()
    }

    pub(crate) fn matches_binding_target(
        &self,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        pins: &crate::discovery::identity::PinnedObjects,
        object: PinnedObjectId,
    ) -> bool {
        let current = &self.candidate.receipt;
        current.domain == binding.domain()
            && current.image == binding.image()
            && Arc::ptr_eq(&current.pin, &binding.pin())
            && current.endpoint.object == object
            && current.watched.same_object_as(pins, object)
    }

    /// The original candidate and proof are private native-validated values.
    /// Equal key/ordinal words from a different collected allocation fail.
    pub(crate) fn matches_admitted(
        &self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
    ) -> bool {
        self.candidate.receipt.matches_admitted_partition(input)
            && self.receipt.proof().matches_admitted(input)
            && input.collected_origin() == Some(self.original)
    }

    pub(crate) fn matches_original(
        &self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        proof: &JournalDomainProof,
    ) -> bool {
        self.matches_admitted(input)
            && self.receipt.proof() == *proof
            && binding.domain() == self.candidate.receipt.domain
            && binding.image() == self.candidate.receipt.image
            && binding.caller() == input.journal_binding().3
            && binding.scope_current()
            && Arc::ptr_eq(&binding.pin(), &self.candidate.receipt.pin)
            && binding
                .provider_for_endpoint(self.candidate.receipt.endpoint)
                .is_some_and(|provider| provider.module() == input.provider_module())
    }

    pub(super) fn validate_scope(
        &self,
        attachment: &crate::attach::AttachedSemanticSet,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    ) -> Result<(), crate::attach::BirthObservationRefusal> {
        if !Arc::ptr_eq(&binding.pin(), &self.candidate.receipt.pin) {
            return Err(crate::attach::BirthObservationRefusal::BindingMismatch);
        }
        if attachment.generation() != self.receipt.closure_generation() {
            return Err(crate::attach::BirthObservationRefusal::GenerationMismatch);
        }
        Ok(())
    }

    /// Ask the next tick to re-observe this witness's key after
    /// live truth raced its take, so the router follows current
    /// truth and the retried take validates. Fail-soft.
    pub(super) fn request_refresh(&self, capture: &SemanticCapture) {
        let receipt = &self.candidate.receipt;
        capture.request_partition_refresh(
            receipt.image,
            receipt.endpoint.file_slot,
            receipt.attachment_slot,
            receipt.pin.pid(),
        );
    }

    /// One retained re-validation that requests a partition refresh
    /// when live truth races it.
    pub(super) fn revalidate_for_take(
        &self,
        capture: &SemanticCapture,
        io: &mut impl CaptureIo,
    ) -> Result<bool, crate::attach::BirthObservationRefusal> {
        match capture.validate_birth_candidate(io, &self.candidate, true) {
            Err(crate::attach::BirthObservationRefusal::EpochDrift) => {
                self.request_refresh(capture);
                Err(crate::attach::BirthObservationRefusal::EpochDrift)
            }
            outcome => outcome,
        }
    }

    /// Birth evidence for one seal: read live, or, once the original
    /// process has provably ended, the last live read if it reaches `cut`.
    pub(crate) fn fresh_evidence(
        &self,
        session: &mut Session,
        capture: &SemanticCapture,
        attachment: &crate::attach::AttachedSemanticSet,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        let losses = SessionIo {
            session,
            targets: &[],
        }
        .call_losses();
        let live = self.live_evidence(session, capture, attachment, binding);
        let control = {
            let maps = session.instance_maps();
            crate::attach::BirthRowReader::read_admission_control(
                &mut crate::attach::LiveBirthRows::over(&maps, binding),
            )
        };
        self.settle_take(
            live,
            &mut SessionIo {
                session,
                targets: &[],
            },
            control,
            capture,
            cut,
            losses,
        )
    }

    /// Whether the last live read still answers for calls from `frontier`
    /// on, now that the process ended.
    fn last_live_covers(
        &self,
        io: &mut impl CaptureIo,
        frontier: crate::semantics_objects::journal::ConsumptionOrdinal,
    ) -> bool {
        let last = self.last_live.get();
        // An attach-observed proof stands across lost calls, live as well.
        last.through >= frontier
            || self.receipt.birth() == BirthKind::AttachObserved
            || last.losses.is_some() && last.losses == io.call_losses()
    }

    /// Keep a live read's result, or answer for an ended process from the
    /// last one. Only the reads the ended process can no longer give are
    /// replaced: the scope, standing, health, attachment and admission
    /// checks run against the present here as for a live process.
    pub(super) fn settle_take(
        &self,
        live: Result<
            crate::semantics_objects::journal::SessionBirthEvidence,
            crate::attach::BirthObservationRefusal,
        >,
        io: &mut impl CaptureIo,
        control: Result<
            p11scope_ebpf_common::JournalAdmissionControl,
            crate::attach::BirthRowError,
        >,
        capture: &SemanticCapture,
        cut: crate::semantics_objects::journal::SealCut,
        losses: Option<u64>,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        use crate::attach::BirthObservationRefusal as Refusal;
        match live {
            Ok(evidence) => {
                self.last_live.set(LastLiveBirth {
                    evidence,
                    through: cut.consumed,
                    losses,
                });
                Ok(evidence)
            }
            // Its marker row went with it, also when it ended between the
            // check that it lives and the read of that row.
            Err(refusal)
                if (matches!(refusal, Refusal::CustodyLost | Refusal::RowUnreadable)
                    && self.candidate.process_ended()
                    || capture.overtaken_by_skip(io, refusal))
                    && self.last_live_covers(io, cut.frontier) =>
            {
                capture.check_birth_standing(io, &self.candidate, true)?;
                if control.map_err(|_| Refusal::RowUnreadable)?.failed != 0 {
                    return Err(Refusal::LatchTripped);
                }
                Ok(self.last_live.get().evidence)
            }
            Err(refusal) => Err(refusal),
        }
    }

    fn live_evidence(
        &self,
        session: &mut Session,
        capture: &SemanticCapture,
        attachment: &crate::attach::AttachedSemanticSet,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        self.validate_scope(attachment, binding)?;
        let before = self.revalidate_for_take(
            capture,
            &mut SessionIo {
                session,
                targets: &[],
            },
        )?;
        let evidence = {
            let maps = session.instance_maps();
            let mut rows = crate::attach::LiveBirthRows::over(&maps, binding);
            crate::attach::observe_retained_birth(
                &mut rows,
                binding,
                attachment,
                &self.admission,
                self.receipt.birth(),
            )?
        };
        let after = self.revalidate_for_take(
            capture,
            &mut SessionIo {
                session,
                targets: &[],
            },
        )?;
        if before || after {
            capture.note_take_drift_tolerated();
        }
        Ok(evidence)
    }

    /// Test-only recheck over substituted I/O: the scan window is measured
    /// on the fixture clock, like every other bound on this path, so a
    /// descheduled test thread never reads a stale window. The production
    /// [`Self::fresh_evidence`] port keeps the wall clock for real I/O.
    #[cfg(test)]
    pub(super) fn fresh_evidence_with(
        &self,
        io: &mut impl CaptureIo,
        rows: &mut impl crate::attach::BirthRowReader,
        capture: &SemanticCapture,
        attachment: &crate::attach::AttachedSemanticSet,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        self.validate_scope(attachment, binding)?;
        let before = self.revalidate_for_take(capture, io)?;
        let evidence = crate::attach::observe_retained_birth(
            rows,
            binding,
            attachment,
            &self.admission,
            self.receipt.birth(),
        )?;
        let after = self.revalidate_for_take(capture, io)?;
        if before || after {
            capture.note_take_drift_tolerated();
        }
        Ok(evidence)
    }
}

/// A seal borrows fresh Session I/O over the same retained witness each time.
#[allow(dead_code)] // Kept inactive until the controller accepts the authority foundation.
pub(crate) struct RetainedBirthSource<'a> {
    pub(crate) witness: &'a RetainedBirthWitness,
    pub(crate) session: &'a mut Session,
    pub(crate) capture: &'a SemanticCapture,
    pub(crate) attachment: &'a crate::attach::AttachedSemanticSet,
    pub(crate) binding:
        &'a crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
}

impl crate::semantics_objects::journal::BirthEvidenceSource for RetainedBirthSource<'_> {
    fn take_birth_evidence(
        &mut self,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        self.witness.fresh_evidence(
            self.session,
            self.capture,
            self.attachment,
            self.binding,
            cut,
        )
    }
}

impl fmt::Debug for CurrentPartitionReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CurrentPartitionReceipt(<private>)")
    }
}
