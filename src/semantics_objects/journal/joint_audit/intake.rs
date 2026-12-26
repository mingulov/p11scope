//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    /// Bounded diagnostics from this frame's immutable audit. These scalar
    /// watermarks cannot advance H3 or authorize delivery or publication.
    pub(crate) fn no_progress_watermarks(&self) -> (u64, Option<u64>, Option<u64>) {
        let (staged_max, floor) = match self.audit.h3 {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => (Some(staged_max), pending_floor),
            H3DispositionEvidence::StagedLoss { .. } | H3DispositionEvidence::Exhausted => {
                (None, None)
            }
        };
        (self.audit.h0_below, staged_max, floor)
    }

    pub(super) fn original_failures(&self) -> impl Iterator<Item = &SealFailure> {
        self.void_failure
            .iter()
            .chain(self.raw_failure.iter())
            .chain(self.failure.iter())
            .chain(
                self.active
                    .as_ref()
                    .and_then(|active| active.outcome.as_ref().err()),
            )
    }

    /// The only constructor requires both actual ingestion and the retained
    /// Session finalizer. Every refusal preserves the original proof and H3
    /// slot. The reservation comes from the canonical ledger's own pool.
    #[allow(clippy::result_large_err)] // Nonallocating refusal returns the original move-only provenance.
    pub(crate) fn audit(
        authorized: SessionAuditInput<'_>,
        attachment: &AttachedSemanticSet,
        fault: &impl FaultEpoch,
    ) -> AuditAcquisition {
        let (ingested, owner, mut finalizer, producers) = authorized.into_parts();
        let preflight = (|| {
            ingested.validate_owner(owner.adapter(), producers)?;
            if !owner
                .adapter()
                .s1only_subjects_are_owned(ingested.frontier())
            {
                return Err(RawQuantumRefusal::DispositionMismatch);
            }
            if attachment.domain() != producers.native_domain() {
                return Err(RawQuantumRefusal::ForeignCapture);
            }
            if !finalizer.ready_for_audit(producers) {
                return Err(RawQuantumRefusal::H3Undisposed);
            }
            if attachment.generation() < owner.adapter().audit.closure_generation() {
                return Err(RawQuantumRefusal::ClosureStale);
            }
            let bytes =
                storage_bound(owner.adapter(), owner.model()).ok_or(RawQuantumRefusal::Capacity)?;
            let storage = owner
                .ledger()
                .resource_reserver()
                .ok_or(RawQuantumRefusal::ForeignLedger)?
                .reserve(bytes)
                .map_err(RawQuantumRefusal::Resource)?;
            Ok((bytes, storage))
        })();
        let (bytes, storage) = match preflight {
            Ok(reserved) => reserved,
            Err(reason) => return Err((ingested, reason)),
        };
        let observed = attachment.generation();
        assert!(
            owner
                .adapter_mut()
                .install_closure_grant(&SessionClosureGrant::observe(attachment))
        );
        let (provenance, frontier) = ingested.into_provenance();
        let audit = JournalAuditReceipt::collect(provenance.collection(), &mut finalizer, observed);
        let (adapter, model) = owner.parts();
        // Finished rejections from a frame that no longer exists have no
        // holder: they drop here, before this frame issues its own.
        adapter.drop_unclaimed_rejections(None);
        // The S1-only negative settles inline when one credit covers it;
        // otherwise the frame holds its ticket and fills it under the
        // service budget before delivery.
        let (raw_failure, raw_fill) = match adapter.refuse_s1only_subjects(model) {
            Some((failure, pending)) => (Some(failure), pending),
            None => (None, None),
        };
        let mark = adapter.rejection_mark();
        let failure = adapter.audit_collected(model, &audit, fault).err();
        let audit_fill = failure
            .as_ref()
            .and_then(|_| adapter.rejection_issued_since(mark));
        // An ingest-break void's abandonment rides the next frame in its
        // own slot, so every pre-break consumer receives it.
        let lost = adapter.end_histories_at_lost_calls(model, failure.as_ref());
        let (void_failure, void_storage, void_bytes) = take_void(owner);
        let (void_failure, lost_fill) = with_lost_calls(void_failure, lost);
        let frame = Self {
            provenance,
            ingress: FrameIngress::Ingested,
            frontier,
            audit,
            raw_failure,
            void_failure,
            failure,
            void_feed_ends_counted: [None; 4],
            consumers: Vec::new(),
            bound: false,
            cursor: 0,
            pending: 0,
            future: 0,
            active: None,
            park_cursor: 0,
            parked_total: 0,
            seal_barrier: super::super::SealBarrierState::default(),
            failure_storage: None,
            targets_storage: None,
            _storage: storage,
            _void_storage: void_storage,
            audit_fill,
            raw_fill,
            lost_fill,
            provisional: false,
            parked: None,
        };
        assert!(
            frame.retained_storage_bytes().is_some_and(|owned| bytes
                .checked_add(void_bytes)
                .is_some_and(|paid| owned <= paid)),
            "audit loss storage exceeds its checked preflight bound"
        );
        Ok(frame)
    }

    /// Take the original negative handoff without creating a clean/admitted
    /// route. Recheck current capacities before the sole H3 take: later model
    /// growth cannot reuse an older raw reservation as a smaller audit bound.
    #[allow(clippy::result_large_err)] // Refusal returns the original paid negative owner.
    pub(crate) fn audit_disposed(
        authorized: SessionDisposedAuditInput<'_>,
        attachment: &AttachedSemanticSet,
        fault: &impl FaultEpoch,
    ) -> DisposedAuditAcquisition {
        let (disposed, owner, mut finalizer, producers) = authorized.into_parts();
        let preflight = (|| {
            disposed.validate_owner(owner.adapter(), producers)?;
            if !owner
                .adapter()
                .disposed_has_only_future_input(disposed.frontier())
            {
                return Err(RawQuantumRefusal::H3Undisposed);
            }
            if attachment.domain() != producers.native_domain() {
                return Err(RawQuantumRefusal::ForeignCapture);
            }
            if !finalizer.ready_for_negative_audit(producers) {
                return Err(RawQuantumRefusal::H3Undisposed);
            }
            if attachment.generation() < owner.adapter().audit.closure_generation() {
                return Err(RawQuantumRefusal::ClosureStale);
            }
            // A raw refusal whose per-row work is still deferred fills
            // later: charge it at its full one-failure bound now.
            let raw_bytes = if owner.adapter().rejections.holds_raw() {
                one_failure_bound(owner.adapter(), owner.model())
            } else {
                disposed.failure().map_or(Some(0), failure_storage)
            }
            .ok_or(RawQuantumRefusal::Capacity)?;
            let bytes = size_of::<Self>()
                .checked_add(raw_bytes)
                .and_then(|bytes| {
                    bytes.checked_add(one_failure_bound(owner.adapter(), owner.model())?)
                })
                .ok_or(RawQuantumRefusal::Capacity)?;
            // Reuse the original full allowance when it still covers the
            // actual buffers and current model. Later growth must acquire a
            // full replacement while the original remains paid and untaken.
            let replacement = if bytes > disposed.prepaid_bytes() {
                Some(
                    owner
                        .ledger()
                        .resource_reserver()
                        .ok_or(RawQuantumRefusal::ForeignLedger)?
                        .reserve(bytes)
                        .map_err(RawQuantumRefusal::Resource)?,
                )
            } else {
                None
            };
            Ok((bytes.max(disposed.prepaid_bytes()), replacement))
        })();
        let (bytes, replacement) = match preflight {
            Ok(paid) => paid,
            Err(reason) => return Err((disposed, reason)),
        };
        let observed = attachment.generation();
        assert!(
            owner
                .adapter_mut()
                .install_closure_grant(&SessionClosureGrant::observe(attachment))
        );
        let (provenance, frontier, reason, raw_failure, raw_storage) = disposed.into_parts();
        let storage = match replacement {
            Some(storage) => {
                // The replacement already covers the original buffers.
                drop(raw_storage);
                storage
            }
            None => raw_storage,
        };
        let audit = JournalAuditReceipt::collect(provenance.collection(), &mut finalizer, observed);
        let (adapter, model) = owner.parts();
        let raw_fill = raw_failure
            .as_ref()
            .and_then(|_| adapter.take_raw_rejection());
        adapter.drop_unclaimed_rejections(raw_fill);
        let mark = adapter.rejection_mark();
        let failure = adapter.audit_collected(model, &audit, fault).err();
        let audit_fill = failure
            .as_ref()
            .and_then(|_| adapter.rejection_issued_since(mark));
        let lost = adapter.end_histories_at_lost_calls(model, failure.as_ref());
        let (void_failure, void_storage, void_bytes) = take_void(owner);
        let (void_failure, lost_fill) = with_lost_calls(void_failure, lost);
        let frame = Self {
            provenance,
            ingress: FrameIngress::Disposed(reason),
            frontier,
            audit,
            raw_failure,
            void_failure,
            failure,
            void_feed_ends_counted: [None; 4],
            consumers: Vec::new(),
            bound: false,
            cursor: 0,
            pending: 0,
            future: 0,
            active: None,
            park_cursor: 0,
            parked_total: 0,
            seal_barrier: super::super::SealBarrierState::default(),
            failure_storage: None,
            targets_storage: None,
            _storage: storage,
            _void_storage: void_storage,
            audit_fill,
            raw_fill,
            lost_fill,
            provisional: false,
            parked: None,
        };
        assert!(
            frame.retained_storage_bytes().is_some_and(|actual| bytes
                .checked_add(void_bytes)
                .is_some_and(|paid| actual <= paid)),
            "negative audit exceeded its fresh precharge"
        );
        Ok(frame)
    }

    pub(crate) fn identity(&self) -> RawQuantumIdentity {
        self.provenance.identity()
    }

    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }

    pub(crate) fn validate_owner(
        &self,
        owner: &JointCaptureOwner,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.provenance.validate_owner(owner.adapter(), producers)?;
        if owner.adapter().consumed_frontier() != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    pub(super) fn retained_storage_bytes(&self) -> Option<usize> {
        size_of::<Self>()
            .checked_add(self.raw_failure.as_ref().map_or(Some(0), failure_storage)?)?
            .checked_add(
                self.void_failure
                    .as_ref()
                    .map_or(Some(0), failure_storage)?,
            )?
            .checked_add(self.failure.as_ref().map_or(Some(0), failure_storage)?)?
            .checked_add(allocation_bytes::<FrameConsumer>(
                self.consumers.capacity(),
            )?)?
            .checked_add(self.active.as_ref().map_or(Some(0), |active| {
                outcome_storage(&active.outcome)?.checked_add(lookup_storage(&active.outcome)?)
            })?)?
            .checked_add(self.parked.as_ref().map_or(Some(0), |parked| {
                outcome_storage(&parked.outcome)?.checked_add(lookup_storage(&parked.outcome)?)
            })?)
    }

    /// Whether an original this frame holds still waits on its deferred
    /// rejection's per-row work.
    pub(super) fn awaits_rejection(&self) -> bool {
        let filling = [self.audit_fill, self.raw_fill, self.lost_fill];
        filling.iter().any(Option::is_some) || self.parked.is_some()
    }

    /// Drive this frame's deferred rejections through the shared service
    /// budget (one leaf unit per row, debited before the read) and fill
    /// each finished one into its original, raw before audit before the lost
    /// calls before the parked seal (their decision order). Returns true when
    /// nothing this frame holds still waits.
    pub(super) fn complete_rejections(
        &mut self,
        adapter: &mut super::super::JournalAdapter,
        model: &mut ObjectSemantics,
        remaining: &mut usize,
    ) -> bool {
        loop {
            let ticket = self
                .raw_fill
                .or(self.audit_fill)
                .or(self.lost_fill)
                .or(self.parked.as_ref().and_then(|parked| parked.ticket));
            let Some(ticket) = ticket else {
                return true;
            };
            if let Some(done) = adapter.take_rejection(ticket) {
                if self.raw_fill == Some(ticket) {
                    self.raw_fill = None;
                    if let Some(raw) = self.raw_failure.as_mut() {
                        raw.fill_rejection(done);
                    }
                } else if self.audit_fill == Some(ticket) {
                    self.audit_fill = None;
                    if let Some(failure) = self.failure.as_mut() {
                        failure.fill_rejection(done);
                    }
                } else if self.lost_fill == Some(ticket) {
                    self.lost_fill = None;
                    if let Some(ended) = self.void_failure.as_mut() {
                        ended.fill_rejection(done);
                    }
                } else if let Some(parked) = self.parked.as_mut() {
                    parked.ticket = None;
                    if let Err(failure) = parked.outcome.as_mut() {
                        failure.fill_rejection(done);
                    }
                }
                continue;
            }
            if *remaining == 0 {
                return false;
            }
            adapter.drive_rejections(model, remaining);
        }
    }

    /// Whether one target's domain lies in an original failure's scope,
    /// including an all-key scope a deferred audit or raw rejection is
    /// still accumulating: those cover every adapter key at its current
    /// era (the scope the cursor will fill, since nothing rebinds a key
    /// while the frame holds it).
    pub(super) fn failure_affects(
        &self,
        adapter: &super::super::JournalAdapter,
        target: &JointFeedTarget,
    ) -> bool {
        let domain = target.bootstrap().domain();
        if self
            .original_failures()
            .any(|failure| failure.affects_domain(domain))
        {
            return true;
        }
        if self.audit_fill.is_none() && self.raw_fill.is_none() {
            return false;
        }
        let proof = target.bootstrap().proof();
        adapter
            .domains
            .key_states()
            .get(&proof.key)
            .is_some_and(|state| {
                super::super::JournalDomainProof {
                    key: proof.key,
                    era: state.era,
                }
                .domain()
                    == domain
            })
    }
}
