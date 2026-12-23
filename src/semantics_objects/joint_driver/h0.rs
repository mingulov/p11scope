//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    #[cfg(test)]
    pub(crate) fn retained_capacities(&self) -> (usize, usize, usize) {
        (
            self.ordered.capacity(),
            self.ordinary.capacity(),
            self.h0_origins.capacity(),
        )
    }

    pub(super) fn collection_failed(&self) -> bool {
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
    pub(super) fn collection_failed_permanent(&self) -> bool {
        self.audit.fault_error.is_some() || self.audit.counter_error
    }

    pub(super) fn contiguous_stream(&self, adapter: &JournalAdapter) -> bool {
        self.cuts.as_ref().is_some_and(|cuts| {
            adapter.accepts_birth_cut(&cuts.birth)
                && adapter.consumed_frontier() == cuts.birth.ordinal
                && adapter
                    .stream
                    .boundary()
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
    pub(super) fn classified_items(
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

    pub(super) fn affecting_images(&self) -> impl Iterator<Item = (u64, u64)> {
        self.classified_items().flat_map(|(item, quiet, _)| {
            let images = match item {
                JournalIngestItem::Journal(JournalRecord::Begin(begin)) => {
                    [Some(JournalAdapter::image_of_begin(begin)), None]
                }
                JournalIngestItem::Journal(JournalRecord::End(end)) => {
                    [Some(super::super::end_image(end)), None]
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

    pub(super) fn disposal_gap(&self, adapter: &JournalAdapter, unlocalized: bool) -> JournalGap {
        if adapter.stream.is_stopped() {
            return JournalGap::Stopped;
        }
        if adapter.stream.is_invalidated() {
            return JournalGap::AdapterInvalidated;
        }
        match self.audit.fault_error {
            Some(FaultReadError::Unreadable) => return JournalGap::FaultUnreadable,
            Some(FaultReadError::Saturated) => return JournalGap::FaultSaturated,
            None => {}
        }
        if self.audit.fault_before != self.audit.fault_after
            || adapter
                .audit
                .last_fault()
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
            ring: self.cuts.as_ref().and_then(|cuts| {
                Some(RingPassage {
                    begun_at: cuts.start.consumed(),
                    produced_at_start: cuts.start.producer_bound(),
                    consumed: cuts.end.as_ref()?.consumed(),
                })
            }),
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
            || !super::super::fingerprint_matches_event(&fingerprint, event)
            || admitted.journal_return_ns() != Some(event.ts_ns)
            || !matches!(
                super::super::endpoint_class(fingerprint.function),
                Some(super::super::EndpointClass::ProvedIrrelevant)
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

    /// Every call of this quantum was made before skipped hooks, in the time
    /// of `fault`: a later epoch the collection read is not about them.
    pub(crate) fn note_before_skip(&mut self, fault: u64) {
        if self.audit.fault_error.is_none() {
            self.audit.fault_before = self.audit.fault_before.min(fault);
            self.audit.fault_after = self.audit.fault_after.min(fault);
        }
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
}
