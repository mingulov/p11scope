//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    pub(super) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        if !self.matches_producers(producers)
            || !adapter
                .session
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

    pub(in crate::semantics_objects::journal) fn ready_for_ingest(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.validate_owner(adapter, producers)?;
        if adapter.stream.stopped || adapter.stream.invalidated {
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
        if adapter.stream.stopped || adapter.stream.invalidated {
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
                .stream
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
        if adapter.stream.stopped || adapter.stream.invalidated {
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
}
