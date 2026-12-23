//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

/// Slices of time that the repeated checks of all current receipts of one
/// pass share. The calls of the batch cannot wait for another pass.
const RECEIPT_RECHECK_SLICES: u32 = 4;

impl SemanticCapture {
    /// Acquire while the original H0 owner is idle, after the quiet prefix was
    /// ingested and before any later appearance. Both cursor snapshots must
    /// be empty; a BUSY reservation is not an absence boundary.
    /// Live through `acquire_absence` (no activation step gates it);
    /// the absence-gate call order above the session reads is a v0.7.3
    /// seam item (same outcome at the only consumer today).
    pub(crate) fn acquire_absence_birth(
        &mut self,
        session: &mut Session,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &crate::attach::AttachedSemanticSet,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        self.absence_acquire_gate()?;
        let producers = session.drain_producers().ok_or(Refusal::StreamCut)?;
        let before = session
            .event_drain()
            .map_err(|_| Refusal::StreamCut)?
            .consumption_cut()
            .map_err(|_| Refusal::StreamCut)?;
        if !before.is_drained() {
            return Err(Refusal::StreamCut);
        }
        let endpoint = session
            .instance_endpoint(slot)
            .ok_or(Refusal::AttachmentMismatch)?;
        let pin = binding.pin();
        let deadline = Instant::now()
            .checked_add(self.limits.scan_slice)
            .ok_or(Refusal::CurrentPartition)?;
        let proof = session
            .prove_image_absence(
                &pin,
                endpoint.object,
                ReadWindow::new(16_384, deadline).map_err(|_| Refusal::CurrentPartition)?,
                self.router.fence(),
                || self.router.fence(),
            )
            .map_err(|_| Refusal::CurrentPartition)?;
        let after = session
            .event_drain()
            .map_err(|_| Refusal::StreamCut)?
            .consumption_cut()
            .map_err(|_| Refusal::StreamCut)?;
        let committed = self.commit_absence_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            proof,
            before,
            after,
            binding,
            attachment,
            slot,
            adapter,
            &producers,
        );
        // A committed absence owns this key's birth: the sighting
        // retry ends. A later call re-arms and may offer again,
        // refused downstream as a duplicate (see
        // joint_machine_absence_selects_exact_subject_with_mixed_ready_and_pending).
        if committed.is_ok() {
            self.router.end_birth_retry(binding.image(), slot);
        }
        committed
    }

    /// The idle gate of an absence acquisition: a stopped capture is
    /// final (no later acquisition can succeed); a busy H0 owner is
    /// the contention retry.
    pub(super) fn absence_acquire_gate(
        &self,
    ) -> Result<(), crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        // The final latches decide before any proof I/O, so a later
        // I/O failure can never mask them as retryable contention.
        self.capture_ended_refusal()?;
        if !self.awaiting.is_empty() || !self.jobs.is_empty() {
            return Err(Refusal::CurrentPartition);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_absence_with(
        &self,
        io: &mut impl CaptureIo,
        proof: crate::attach::image_query::ImageAbsenceProof,
        before: crate::events::EventsConsumptionCut,
        after: crate::events::EventsConsumptionCut,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &crate::attach::AttachedSemanticSet,
        slot: u32,
        adapter: &mut JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<CommittedAbsenceBirth, crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        self.birth_health_with(io)?;
        if self.stopped
            || !self.awaiting.is_empty()
            || !self.jobs.is_empty()
            || io.domain() != Some(self.router.domain())
            || !binding.scope_current()
            || proof.domain() != self.router.domain()
            || proof.image() != binding.image()
            || attachment.domain() != self.router.domain()
            || proof.attach_generation() != attachment.generation()
            || proof.fence() != self.router.fence()
        {
            return Err(Refusal::CurrentPartition);
        }
        if proof.fence() != self.router.fence()
            || proof.epochs().fault != self.fault
            || proof.epochs().sticky != self.sticky
        {
            return Err(Refusal::NegativeFenceMismatch);
        }
        let endpoint = io.endpoint(slot).ok_or(Refusal::AttachmentMismatch)?;
        if proof.file_slot() != endpoint.file_slot {
            return Err(Refusal::AppearanceForeign);
        }
        let pin = binding.pin();
        if !self
            .bindings
            .get(&proof.image().task_cookie)
            .is_some_and(|retained| {
                retained.current
                    && retained.image == proof.image()
                    && Arc::ptr_eq(&retained.pin, &pin)
            })
            || !matches!(
                pin.original_generation_state(),
                Ok(crate::process::OriginalGenerationState::Current)
            )
        {
            return Err(Refusal::CustodyLost);
        }
        if !before.is_drained() || !after.is_drained() || !before.same_boundary(&after) {
            return Err(Refusal::StreamCut);
        }
        let cut = adapter
            .resolve_birth_cut(&after, producers)
            .map_err(|_| Refusal::StreamCut)?;
        if !adapter.quiet_sighting_at(proof.image(), &cut) {
            return Err(Refusal::AbsenceHistory);
        }
        let watched = io
            .retained_attachment(slot)
            .map_err(|_| Refusal::AttachmentMismatch)?;
        if watched.check_unchanged() != Ok(true) {
            return Err(Refusal::AttachmentMismatch);
        }
        Ok(CommittedAbsenceBirth {
            proof,
            pin,
            watched,
            capture: self.identity,
            cut,
        })
    }

    /// The three latches never clear, so each is a final refusal with
    /// its own slot (checked in this order); only a domain or health
    /// mismatch, which a later tick can catch up, stays the contention
    /// retry. One owner for every birth gate.
    pub(super) fn capture_ended_refusal(
        &self,
    ) -> Result<(), crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        if self.stopped {
            return Err(Refusal::Stopped);
        }
        if self.exhausted {
            return Err(Refusal::AuthorityExhausted);
        }
        if self.image_failed {
            return Err(Refusal::CoverageFailed);
        }
        Ok(())
    }

    pub(super) fn birth_health_with(
        &self,
        io: &mut impl CaptureIo,
    ) -> Result<(), crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        #[cfg(test)]
        if self.hold_takes_for_test {
            return Err(Refusal::CurrentPartition);
        }
        self.capture_ended_refusal()?;
        if io.domain() != Some(self.router.domain()) {
            return Err(Refusal::CurrentPartition);
        }
        let health = io.health().map_err(|_| Refusal::CurrentPartition)?;
        if health.fault != self.fault || health.sticky != self.sticky || health.sticky != 0 {
            return Err(Refusal::CurrentPartition);
        }
        Ok(())
    }

    /// Everything the capture can say about the candidate without asking
    /// its process: identity, health, custody of the pin, standing of the
    /// observation and the attachment. Returns whether the observation
    /// moved on within the same instance, and its current epochs.
    pub(super) fn check_birth_standing(
        &self,
        io: &mut impl CaptureIo,
        candidate: &H0BirthCandidate,
        retained: bool,
    ) -> Result<(bool, CompleteEpochs), crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        use crate::discovery::instances::BirthPartitionStanding;
        if candidate.capture != self.identity {
            return Err(Refusal::CaptureDrift);
        }
        self.birth_health_with(io)?;
        let receipt = &candidate.receipt;
        let binding = self
            .bindings
            .get(&receipt.image.task_cookie)
            .ok_or(Refusal::CustodyLost)?;
        if !binding.current
            || binding.domain != receipt.domain
            || binding.image != receipt.image
            || !Arc::ptr_eq(&binding.pin, &receipt.pin)
            || receipt.pin.pidfd().is_err()
        {
            return Err(Refusal::CustodyLost);
        }
        let mut tolerated = false;
        let mut effective = receipt.epochs;
        match self.birth_standing(receipt) {
            BirthPartitionStanding::Current => {}
            BirthPartitionStanding::Continuous { epochs } if retained => {
                tolerated = true;
                effective = epochs;
            }
            _ => return Err(Refusal::WitnessStale),
        }
        if io.endpoint(receipt.attachment_slot) != Some(receipt.endpoint) {
            return Err(Refusal::AttachmentMismatch);
        }
        let target = io
            .retained_attachment(receipt.attachment_slot)
            .map_err(|_| Refusal::AttachmentMismatch)?;
        if !Arc::ptr_eq(
            &target.retirement_lease(),
            &receipt.watched.retirement_lease(),
        ) || target.check_unchanged() != Ok(true)
            || receipt.watched.check_unchanged() != Ok(true)
        {
            return Err(Refusal::AttachmentMismatch);
        }
        Ok((tolerated, effective))
    }

    /// Read-only birth checks never run H0's mutating audit or consume pending
    /// originals. The next actual H0 tick publishes every negative/resolution.
    ///
    /// Returns whether the take tolerated same-instance drift: a
    /// retained receipt whose instance still names the current
    /// partition validates the live re-read against current truth
    /// instead of failing the stale receipt forever. Registration
    /// (`retained == false`) keeps demanding the newest exact
    /// observation. Every current-truth check stays strict under
    /// tolerance: capture, custody, attachment, health, fence and
    /// the live re-read must all agree with now.
    ///
    /// Router standing cannot move mid-validate: this takes only
    /// `&self`, the router holds no interior mutability, and the
    /// I/O leaf reaches no router state, so one standing check
    /// decides. Live moves between takes are caught by the
    /// before/after re-validation pair around the native read,
    /// not here.
    pub(super) fn validate_birth_candidate(
        &self,
        io: &mut impl CaptureIo,
        candidate: &H0BirthCandidate,
        retained: bool,
    ) -> Result<bool, crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        let receipt = &candidate.receipt;
        let (tolerated, effective) = self.check_birth_standing(io, candidate, retained)?;
        let started = io.now();
        let deadline = started
            .checked_add(self.limits.scan_slice)
            .ok_or(Refusal::TakeDeadline)?;
        let state = io.receipt_state(
            &receipt.pin,
            receipt.image,
            receipt.endpoint,
            receipt.attachment_slot,
            deadline,
        );
        let cut = matches!(state, Err(CurrentReceiptRefusal::Deadline));
        self.note_read(started, io.now(), cut);
        let state = state.map_err(|refusal| match refusal {
            CurrentReceiptRefusal::Custody => Refusal::CustodyLost,
            CurrentReceiptRefusal::Attachment => Refusal::AttachmentMismatch,
            CurrentReceiptRefusal::Epoch => Refusal::EpochDrift,
            CurrentReceiptRefusal::Deadline => Refusal::TakeDeadline,
            // A failed native read stays unclassified: unknown,
            // not negative. Domain, Partition and Stopped cannot
            // come out of a receipt-state read.
            _ => Refusal::CurrentPartition,
        })?;
        self.birth_health_with(io)?;
        if state.image != receipt.image {
            return Err(Refusal::WitnessStale);
        }
        if state.epochs != effective {
            // Live ahead of the newest accepted observation races
            // for the refresh scan to prove: the take carries no
            // ranges and sees no recorded absence or storage break,
            // so only a re-observation that re-proves the same
            // instance can validate.
            return Err(Refusal::EpochDrift);
        }
        if io.endpoint(receipt.attachment_slot) != Some(receipt.endpoint)
            || !Arc::ptr_eq(
                &state.watched.retirement_lease(),
                &receipt.watched.retirement_lease(),
            )
            || state.watched.check_unchanged() != Ok(true)
        {
            return Err(Refusal::AttachmentMismatch);
        }
        Ok(tolerated)
    }

    /// Validate a birth candidate against its live process, or, once that
    /// process has provably ended, against everything but the process: the
    /// scan that proved its load ran while it lived.
    ///
    /// A read that ran out of time says nothing about the process: on a busy
    /// host the observer itself did not get to run. The birth is then checked
    /// again in the next pass. Age alone refuses nothing: every read compares
    /// the process, its program and its loads with what the scan proved.
    pub(super) fn validate_birth_even_if_ended(
        &self,
        io: &mut impl CaptureIo,
        candidate: &H0BirthCandidate,
    ) -> Result<(), crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        match self.validate_birth_candidate(io, candidate, false) {
            Err(Refusal::CustodyLost) if candidate.process_ended() => {
                self.check_birth_standing(io, candidate, false).map(drop)
            }
            outcome => outcome.map(drop),
        }
    }

    /// A pass starts: its reads have one slice of time together.
    pub(crate) fn begin_read_pass(&self) {
        self.pass_reads.store(0, Ordering::Relaxed);
    }

    /// Whether the reads of this pass have used up its time. It says only
    /// that no further one starts; a finished one always counts.
    pub(crate) fn read_pass_over(&self) -> bool {
        self.pass_reads_took() >= self.limits.scan_slice
    }

    fn pass_reads_took(&self) -> Duration {
        Duration::from_nanos(self.pass_reads.load(Ordering::Relaxed))
    }

    /// A read can be cut a little before its time is over: the kernel side
    /// has the same limit and starts nothing it could not finish.
    fn note_read(&self, started: Instant, now: Instant, cut: bool) {
        let spent = now.saturating_duration_since(started);
        let nanos = u64::try_from(spent.as_nanos()).unwrap_or(u64::MAX);
        self.pass_reads.fetch_add(nanos, Ordering::Relaxed);
        self.note_late_read(cut || spent >= self.limits.scan_slice);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_birth(
        &mut self,
        mut candidate: H0BirthCandidate,
        absence: Option<CommittedAbsenceBirth>,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &crate::attach::AttachedSemanticSet,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        rows: &mut impl crate::attach::BirthRowReader,
    ) -> Result<RetainedBirthWitness, crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        // A consumed candidate ends the key's sighting retry,
        // whatever its outcome; later calls re-arm for one more
        // attempt per call epoch (see
        // remint_rearms_a_fresh_birth_retry). A quiet key never
        // renews H0 novelty.
        self.router.end_birth_retry(
            candidate.receipt.image,
            candidate.receipt.endpoint.file_slot,
        );
        let (native, image, router, _) = admitted.journal_binding();
        if native != candidate.receipt.domain
            || image != candidate.receipt.image
            || !candidate.receipt.ids.contains(&router)
            || !proof.matches_admitted(admitted)
            || !admitted
                .collected_origin()
                .is_some_and(|origin| origin.in_quantum(candidate.quantum))
            || !Arc::ptr_eq(&binding.pin(), &candidate.receipt.pin)
        {
            return Err(Refusal::BindingMismatch);
        }
        let birth = if let Some(absence) = absence {
            if absence.capture != self.identity
                || !Arc::ptr_eq(&absence.pin, &candidate.receipt.pin)
                || !Arc::ptr_eq(
                    &absence.watched.retirement_lease(),
                    &candidate.receipt.watched.retirement_lease(),
                )
                || absence.proof.domain() != native
                || absence.proof.image() != image
                || absence.proof.file_slot() != candidate.receipt.endpoint.file_slot
                || absence.proof.attach_generation() != attachment.generation()
            {
                return Err(Refusal::AppearanceForeign);
            }
            if absence.proof.fence() != self.router.fence()
                || candidate.receipt.fence != absence.proof.fence()
            {
                return Err(Refusal::NegativeFenceMismatch);
            }
            let before = absence.proof.epochs();
            let after = candidate.receipt.epochs;
            if after.local < before.local
                || after.global < before.global
                || (after.local == before.local && after.global == before.global)
                || after.fault != before.fault
            {
                return Err(Refusal::AppearanceNotAdvanced);
            }
            if !absence.cut.same_stream(&candidate.cut)
                || !adapter.quiet_sighting_at(image, &absence.cut)
            {
                return Err(Refusal::AbsenceHistory);
            }
            candidate.cut = absence.cut;
            BirthKind::AbsenceAppearance
        } else {
            BirthKind::ExecMarker
        };
        if !adapter.accepts_birth_cut(&candidate.cut) {
            return Err(Refusal::StreamCut);
        }
        let admission = crate::attach::BirthAdmissionBinding::from_admitted(admitted);
        // DEMO-4 late attach: an exec-marker birth falls back to
        // attach-observed at the same cut only when native truth
        // shows the task predates this closure — no marker row at
        // all, or a row the exec hook never stamped (generation 0,
        // unpublished marker) — or when the row is DIRTY under this
        // closure (v0.7.0 issue 1: DIRTY sticks for the task's life,
        // so the stronger exec/absence proof can never land on a
        // later candidate, and absence needs an unpublished marker).
        // The attach birth proves custody, image and closure only;
        // pre-cut history stays first-observed / not attributed. A
        // task stamped under this (or a later) closure with any
        // other unready word keeps the closed exec refusal: its
        // stronger exec/absence proof may still land on a later
        // candidate, and an early attach birth must not preempt it.
        // Absence births never take this fallback; a process that ended
        // before its row was read is attach-observed whatever the kind.
        let mut birth = birth;
        let evidence = match crate::attach::observe_retained_birth(
            rows, binding, attachment, &admission, birth,
        ) {
            Ok(evidence) => evidence,
            Err(Refusal::RowUnreadable | Refusal::CustodyLost) if candidate.process_ended() => {
                birth = BirthKind::AttachObserved;
                crate::attach::observe_ended_birth(rows, binding, attachment, &admission)?
            }
            Err(refusal)
                if birth == BirthKind::ExecMarker
                    && matches!(
                        refusal,
                        Refusal::RowUnreadable
                            | Refusal::MarkerNotReady
                            | Refusal::GenerationMismatch
                    ) =>
            {
                let (predates_closure, dirty_under_closure) = match rows.read_marker_row() {
                    Err(_) => (true, false),
                    Ok(record) => {
                        let word = p11scope_ebpf_common::journal_marker::read_word(
                            record.journal_bootstrap,
                        );
                        let predates = record.exec_attach_gen == 0
                            && word
                                == p11scope_ebpf_common::journal_marker::MarkerRead::Unpublished;
                        // A future stamp still refuses: native truth
                        // from the future cannot witness this closure.
                        let dirty = record.exec_attach_gen <= attachment.generation()
                            && word == p11scope_ebpf_common::journal_marker::MarkerRead::Dirty;
                        (predates, dirty)
                    }
                };
                if !predates_closure && !dirty_under_closure {
                    return Err(refusal);
                }
                birth = BirthKind::AttachObserved;
                crate::attach::observe_retained_birth(rows, binding, attachment, &admission, birth)?
            }
            Err(refusal) => return Err(refusal),
        };
        let authorization = ValidatedH0Birth {
            proof: *proof,
            birth,
            cut: candidate.cut.clone(),
            closure_generation: attachment.generation(),
            evidence,
        };
        let grant = crate::semantics_objects::journal::SessionBirthGrant::issue(authorization);
        let receipt = match BootstrapReceipt::attest(adapter, &grant) {
            Ok(receipt) => receipt,
            Err(crate::semantics_objects::journal::BirthRefusal::NoveltyBroken)
                if birth == BirthKind::ExecMarker
                    && (adapter.shed_taint_lifted((image.task_cookie, image.exec_id))
                        || adapter.novelty_broken_reseed_eligible((
                            image.task_cookie,
                            image.exec_id,
                        ))) =>
            {
                // Shed-then-bind (browser-bootstrap) or void reseed: a
                // fresh exec whose READY marker verified above, but whose
                // pre-cut history was sighted below the cut, can never
                // exec-birth. Its shed-taint lifted on timely binding, or
                // its first affecting call sits at/below the void
                // watermark, so it births as attach-observed at the same
                // cut instead; pre-cut history stays first-observed /
                // not attributed. Only lifted or first-affecting-fenced
                // images fall back; unfenced sheds without a lift,
                // absences and contradiction taints keep refusing. The
                // fallback birth's seal still refuses staged history
                // the cut does not cover, so a post-void call staged
                // before the cut cannot certify through the fallback.
                let fallback =
                    crate::semantics_objects::journal::SessionBirthGrant::issue(ValidatedH0Birth {
                        proof: *proof,
                        birth: BirthKind::AttachObserved,
                        cut: candidate.cut.clone(),
                        closure_generation: attachment.generation(),
                        evidence,
                    });
                BootstrapReceipt::attest(adapter, &fallback).map_err(|_| Refusal::AbsenceHistory)?
            }
            Err(_) => return Err(Refusal::AbsenceHistory),
        };
        Ok(RetainedBirthWitness {
            last_live: std::cell::Cell::new(LastLiveBirth {
                evidence,
                through: adapter.consumed_frontier(),
                losses: None,
            }),
            candidate,
            admission,
            original: admitted
                .collected_origin()
                .expect("the actual admitted origin was validated before native observation"),
            receipt,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn consume_birth(
        &mut self,
        session: &mut Session,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        admitted: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
        attachment: &crate::attach::AttachedSemanticSet,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, crate::attach::BirthObservationRefusal> {
        use crate::attach::BirthObservationRefusal as Refusal;
        offer.read = !self.read_pass_over();
        let checked = if offer.read {
            let candidate = offer.candidate.as_ref().ok_or(Refusal::BindingMismatch)?;
            self.validate_birth_even_if_ended(
                &mut SessionIo {
                    session,
                    targets: &[],
                },
                candidate,
            )
        } else {
            Err(Refusal::TakeDeadline)
        };
        if let Err(refusal) = checked {
            offer.absence = absence;
            return Err(refusal);
        }
        let candidate = offer.candidate.take().ok_or(Refusal::BindingMismatch)?;
        let from_absence = absence.is_some();
        let losses = SessionIo {
            session,
            targets: &[],
        }
        .call_losses();
        let witness = {
            let maps = session.instance_maps();
            let mut rows = crate::attach::LiveBirthRows::over(&maps, binding);
            self.finish_birth(
                candidate, absence, admitted, binding, attachment, proof, adapter, &mut rows,
            )?
        };
        if let Err(refusal) = self.validate_birth_even_if_ended(
            &mut SessionIo {
                session,
                targets: &[],
            },
            &witness.candidate,
        ) {
            // The absence is used up, so a birth from one is not repeated.
            offer.candidate = (!from_absence).then_some(witness.candidate);
            return Err(refusal);
        }
        witness.last_live.set(LastLiveBirth {
            losses,
            ..witness.last_live.get()
        });
        Ok(witness)
    }

    pub(crate) fn validate_current(
        &mut self,
        session: &mut Session,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        self.validate_current_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            receipt,
            report,
        )
    }

    pub(super) fn validate_current_with(
        &mut self,
        io: &mut impl CaptureIo,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        use CurrentReceiptRefusal as Refusal;
        if io.domain() != Some(self.router.domain()) || receipt.domain != self.router.domain() {
            return Err(Refusal::Domain);
        }
        if self.stopped {
            return Err(Refusal::Stopped);
        }
        let binding = self
            .bindings
            .get(&receipt.image.task_cookie)
            .ok_or(Refusal::Custody)?;
        if !binding.current
            || binding.domain != receipt.domain
            || binding.image != receipt.image
            || !Arc::ptr_eq(&binding.pin, &receipt.pin)
            || receipt.pin.pidfd().is_err()
        {
            return Err(Refusal::Custody);
        }
        if io.endpoint(receipt.attachment_slot) != Some(receipt.endpoint) {
            return Err(Refusal::Attachment);
        }
        let target = io.retained_attachment(receipt.attachment_slot)?;
        if !Arc::ptr_eq(
            &target.retirement_lease(),
            &receipt.watched.retirement_lease(),
        ) || target.check_unchanged() != Ok(true)
            || receipt.watched.check_unchanged() != Ok(true)
        {
            return Err(Refusal::Attachment);
        }
        if !self.audit(io, report) {
            return Err(Refusal::Audit);
        }
        if !self.receipt_partition_matches(receipt) {
            return Err(Refusal::Partition);
        }
        let mut state = Err(Refusal::Deadline);
        for _ in 0..RECEIPT_RECHECK_SLICES {
            let started = io.now();
            let Some(deadline) = started.checked_add(self.limits.scan_slice) else {
                break;
            };
            state = io.receipt_state(
                &receipt.pin,
                receipt.image,
                receipt.endpoint,
                receipt.attachment_slot,
                deadline,
            );
            let cut = matches!(state, Err(Refusal::Deadline));
            self.note_read(started, io.now(), cut);
            // Out of time says nothing about the process: read again, as
            // long as the receipts of this pass have time left together.
            if !cut || self.pass_reads_took() >= self.limits.scan_slice * RECEIPT_RECHECK_SLICES {
                break;
            }
        }
        if !self.audit(io, report) {
            return Err(Refusal::Audit);
        }
        // A failed native read is permanent even when the later audit itself
        // succeeded. Ordinary epoch/attachment refusals do not restamp proof.
        let state = match state {
            Err(Refusal::Audit) => {
                self.fail_coverage(
                    io,
                    report,
                    CoverageFailureTrigger::ReceiptRead {
                        refusal: Refusal::Audit,
                    },
                );
                return Err(Refusal::Audit);
            }
            // An ended process has no state to re-read, and nothing more
            // can happen to the load its scan proved: only what the rest of
            // this check covers can still take the proof away.
            Err(Refusal::Custody) if receipt.pin.original_ended() => {
                if io.endpoint(receipt.attachment_slot) != Some(receipt.endpoint) {
                    return Err(Refusal::Attachment);
                }
                if !self.receipt_partition_matches(receipt) {
                    return Err(Refusal::Partition);
                }
                return Ok(());
            }
            // Still out of time: the next pass proves it again. The caller
            // names the calls of this batch that needed it.
            Err(Refusal::Deadline) => {
                self.request_partition_refresh(
                    receipt.image,
                    receipt.endpoint.file_slot,
                    receipt.attachment_slot,
                    receipt.pin.pid(),
                );
                return Err(Refusal::Deadline);
            }
            result => result?,
        };
        if state.image != receipt.image || state.epochs != receipt.epochs {
            return Err(Refusal::Epoch);
        }
        if io.endpoint(receipt.attachment_slot) != Some(receipt.endpoint)
            || !Arc::ptr_eq(
                &state.watched.retirement_lease(),
                &receipt.watched.retirement_lease(),
            )
            || state.watched.check_unchanged() != Ok(true)
        {
            return Err(Refusal::Attachment);
        }
        if !self.receipt_partition_matches(receipt) {
            return Err(Refusal::Partition);
        }
        Ok(())
    }

    pub(super) fn receipt_partition_matches(&self, receipt: &CurrentPartitionReceipt) -> bool {
        self.router.current_partition_matches(
            receipt.domain,
            receipt.image,
            receipt.endpoint.file_slot,
            receipt.epochs,
            receipt.fence,
            &receipt.ids,
        )
    }

    pub(super) fn birth_standing(
        &self,
        receipt: &CurrentPartitionReceipt,
    ) -> crate::discovery::instances::BirthPartitionStanding {
        self.router.birth_partition_standing(
            receipt.domain,
            receipt.image,
            receipt.endpoint.file_slot,
            receipt.epochs,
            receipt.fence,
            &receipt.ids,
        )
    }
}
