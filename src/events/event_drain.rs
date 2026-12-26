//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

#[allow(private_bounds)] // Staging stays crate-private; only the public drain names this queue.
impl<S: BoundedRecordSource> EventDrain<StagedEvents<S>> {
    /// Production staging entry: move up to `quantum` records off the
    /// ring into the queue, never past `stop` when bounded.
    pub(crate) fn stage_events(
        &mut self,
        quantum: usize,
        stop: Option<usize>,
    ) -> EventsStageOutcome {
        self.source.stage(quantum, stop)
    }

    /// Records that left the ring through this drain, whether already
    /// popped by a poll or still sitting in the staging queue: the exact
    /// ring-exit total for the cross-check. Staging moves the ring cursor
    /// without polling, so `consumed` alone would lag by the queue.
    pub(crate) fn ring_exited(&self) -> u64 {
        self.consumed()
            .saturating_add(u64::try_from(self.source.staged_len()).unwrap_or(u64::MAX))
    }
}

impl<S: RecordSource> EventDrain<S> {
    pub(crate) fn begin_root_tail(&mut self, tail: &mut OwnedRootTail) -> Result<()>
    where
        S: BoundedRecordSource,
    {
        let result = (|| {
            tail.check_failed()?;
            anyhow::ensure!(tail.positions.is_none(), "root tail snapshot already taken");
            anyhow::ensure!(
                self.domain_id() == tail.exit.domain().id(),
                "foreign EVENTS domain"
            );
            let p = self.source.positions();
            let distance = p.producer.wrapping_sub(p.consumer);
            anyhow::ensure!(
                p.capacity >= 8
                    && p.capacity.is_power_of_two()
                    && p.consumer.is_multiple_of(8)
                    && p.producer.is_multiple_of(8)
                    && distance < p.capacity,
                "invalid root tail boundary"
            );
            tail.remaining = distance;
            tail.positions = Some(p);
            // The deadline grows with the snapshot it must reduce.
            if let Some(deadline) = tail.deadline.checked_add(root_tail_decode_budget(distance)) {
                tail.deadline = deadline;
            }
            Ok(())
        })();
        if result.is_err() {
            tail.failed = true;
        }
        result.context("root_tail_incomplete: snapshot")
    }

    pub(crate) fn poll_root_tail(
        &mut self,
        tail: &mut OwnedRootTail,
        quantum: usize,
        mut reduce: impl FnMut(Event) -> Result<()>,
    ) -> Result<RootTailProgress>
    where
        S: BoundedRecordSource,
    {
        let result = (|| {
            tail.check_failed()?;
            let p = tail
                .positions
                .as_mut()
                .context("root tail has no snapshot")?;
            anyhow::ensure!(
                self.domain_id() == tail.exit.domain().id(),
                "foreign EVENTS domain"
            );
            anyhow::ensure!(
                self.source.consumer() == p.consumer,
                "unexpected EVENTS consumer cursor"
            );
            for _ in 0..quantum {
                let progress = match self.source.bounded_record(p.producer)? {
                    BoundedRecord::Item(item) => {
                        self.consumed = self.consumed.saturating_add(1);
                        match decode_transport_record(&item, self.object_transport.as_deref())
                            .map(|record| record.event)
                        {
                            Some(event) => {
                                note_taken(&self.calls_taken, self.trace_tap.as_ref(), &event);
                                reduce(event)?;
                            }
                            None => {
                                self.malformed += 1;
                                if let Some(tap) = &self.trace_tap {
                                    tap.observe_failure();
                                }
                            }
                        }
                        drop(item);
                        RootTailProgress::Yielded
                    }
                    BoundedRecord::Pending => RootTailProgress::Pending,
                    BoundedRecord::Reached => RootTailProgress::Reached,
                };
                let current = self.source.consumer();
                let delta = current.wrapping_sub(p.consumer);
                anyhow::ensure!(
                    delta <= tail.remaining && delta < p.capacity && delta % 8 == 0,
                    "crossed root tail boundary"
                );
                tail.remaining -= delta;
                p.consumer = current;
                anyhow::ensure!(
                    current.wrapping_add(tail.remaining) == p.producer,
                    "invalid root tail progress"
                );
                if tail.remaining == 0 && current == p.producer {
                    tail.reached = true;
                    return Ok(RootTailProgress::Reached);
                }
                anyhow::ensure!(
                    progress != RootTailProgress::Reached,
                    "reader reached before semantic prefix"
                );
                if progress == RootTailProgress::Pending {
                    return Ok(progress);
                }
            }
            Ok(RootTailProgress::Yielded)
        })();
        if result.is_err() {
            tail.failed = true;
            if let Some(tap) = &self.trace_tap {
                tap.observe_failure();
            }
        }
        result.context("root_tail_incomplete: bounded reduction")
    }
}

/// Drains the `EVENTS` ring buffer, handing each well-formed record to a
/// caller-supplied closure and counting the rest as malformed.
pub struct EventDrain<S> {
    pub(super) source: S,
    pub(super) malformed: u64,
    pub(super) malformed_reported: u64,
    /// Records taken off the ring through any poll path, malformed ones
    /// included: the userspace half of the per-ring cross-check. Staged
    /// queue pops count on consumption (see `ring_exited` for the
    /// ring-exit total while items sit staged).
    pub(super) consumed: u64,
    pub(super) calls_taken: CallsTaken,
    pub(super) domain: Option<EventsDomain>,
    pub(super) trace_tap: Option<crate::attach::detailed_identity::ProofTap>,
    pub(super) object_transport: Option<ObjectTransportRows>,
    pub(super) cut_lineage: OnceLock<Option<u64>>,
}

#[allow(private_bounds)] // Only crate-private cut methods use this private reader seam.
impl<S: BoundedRecordSource> EventDrain<S> {
    pub(crate) fn consumption_cut(&self) -> Result<EventsConsumptionCut, EventsCutRefusal> {
        let events = self.domain.as_ref().ok_or(EventsCutRefusal::Untracked)?;
        let positions = self.source.positions();
        if positions.consumer != self.source.consumer()
            || !positions.consumer.is_multiple_of(8)
            || !positions.producer.is_multiple_of(8)
            || positions.capacity == 0
            || !positions.capacity.is_power_of_two()
            || positions
                .producer
                .checked_sub(positions.consumer)
                .is_none_or(|unread| unread > positions.capacity)
            || positions.consumer == usize::MAX
            || positions.producer == usize::MAX
        {
            return Err(EventsCutRefusal::Positions);
        }
        if self.malformed == u64::MAX || self.source.discarded() == u64::MAX {
            return Err(EventsCutRefusal::Exhausted);
        }
        let cursor = self
            .cut_lineage
            .get_or_init(|| {
                NEXT_EVENTS_CURSOR
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                        last.checked_add(1)
                    })
                    .ok()
                    .map(|last| last + 1)
            })
            .ok_or(EventsCutRefusal::Exhausted)?;
        Ok(EventsConsumptionCut {
            events: events.clone(),
            cursor,
            consumer: positions.consumer,
            producer: positions.producer,
            malformed: self.malformed,
            discarded: self.source.discarded(),
        })
    }
}

impl<S: RecordSource> EventDrain<S> {
    pub(crate) fn attach_trace_tap(
        &mut self,
        tap: crate::attach::detailed_identity::ProofTap,
    ) -> Result<(), crate::attach::detailed_identity::TraceProofUnknown> {
        if !self
            .domain
            .as_ref()
            .is_some_and(|domain| tap.matches_events(domain))
        {
            return Err(crate::attach::detailed_identity::TraceProofUnknown::DomainMismatch);
        }
        self.trace_tap = Some(tap);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn over(source: S) -> Self {
        Self {
            source,
            malformed: 0,
            malformed_reported: 0,
            consumed: 0,
            calls_taken: CallsTaken::default(),
            domain: None,
            trace_tap: None,
            object_transport: None,
            cut_lineage: OnceLock::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> &S {
        &self.source
    }
    #[cfg(test)]
    pub(crate) fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    #[cfg(test)]
    pub(crate) fn over_domain(source: S, domain: EventsDomain) -> Self {
        Self {
            source,
            malformed: 0,
            malformed_reported: 0,
            consumed: 0,
            calls_taken: CallsTaken::default(),
            domain: Some(domain),
            trace_tap: None,
            object_transport: None,
            cut_lineage: OnceLock::new(),
        }
    }
    #[cfg(test)]
    pub(crate) fn over_test_domain(source: S, id: u64) -> Self {
        if id == 0 {
            Self::over(source)
        } else {
            Self::over_domain(source, EventsDomain::test_standin(id))
        }
    }
    pub(crate) fn domain_id(&self) -> u64 {
        self.domain.as_ref().map_or(0, EventsDomain::id)
    }

    /// Records this drain's polls took off the ring so far, malformed
    /// ones included. Queue pops count on consumption; items still
    /// sitting in the staging queue left the ring but are not counted
    /// here yet (see `ring_exited`).
    pub(crate) fn consumed(&self) -> u64 {
        self.consumed
    }

    #[cfg(test)]
    pub(crate) fn calls_taken(&self) -> CallsTaken {
        self.calls_taken.clone()
    }

    /// Count into `taken` from now on: called before the first read.
    pub(crate) fn count_calls_into(&mut self, taken: CallsTaken) {
        self.calls_taken = taken;
    }

    /// Drains up to `quantum` records without blocking; `None` reads the
    /// ring whole with no bound. Production always passes an explicit
    /// bound (`poll_quantum`); unbounded polls are tests pinning drain
    /// behavior on finite scripts. Returns `true` when it stopped with
    /// records possibly still queued — the quantum was reached or `f`
    /// broke — and `false` once the ring read empty.
    pub fn poll(
        &mut self,
        quantum: Option<usize>,
        mut f: impl FnMut(Event) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_transport_record(&item, self.object_transport.as_deref())
                .map(|record| record.event)
            {
                Some(event) => {
                    note_taken(&self.calls_taken, self.trace_tap.as_ref(), &event);
                    if f(event).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// `poll` delivering whole records, private continuity included, for the
    /// load-instance router (Task 3 Stage A). Same bound, malformed counting
    /// and stop semantics as `poll`.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn poll_records(
        &mut self,
        quantum: Option<usize>,
        mut f: impl FnMut(EventRecord) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_transport_record(&item, self.object_transport.as_deref()) {
                Some(record) => {
                    note_taken(&self.calls_taken, self.trace_tap.as_ref(), &record.event);
                    if f(record).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// `poll_records` delivering whole records with the optional
    /// validated object tail intact (slice D transport). The caller
    /// supplies the frozen receipt-bound descriptor table: only the
    /// reviewed allowlisted attested lane decodes 608-byte records;
    /// malformed tails and lengths count exactly like before, through
    /// this same single cursor. Bare consumers keep `poll_records`.
    pub(crate) fn poll_object_records(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        mut f: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
    ) -> bool {
        let mut left = quantum;
        loop {
            if left == Some(0) {
                return true;
            }
            let Some(item) = self.source.next_record() else {
                return false;
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            self.consumed = self.consumed.saturating_add(1);
            match decode_object_record(&item, descriptors) {
                Some(record) => {
                    note_taken(
                        &self.calls_taken,
                        self.trace_tap.as_ref(),
                        &record.base.event,
                    );
                    if f(record).is_break() {
                        return true;
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// One-cursor dispatch poll (H8): each consumed record goes to exactly
    /// one consumer by length — 368/608-byte forms through the existing
    /// object decoder to `ordinary`, journal forms through the frozen
    /// journal validators, with UNJOURNALED ENDs normalized to `ordinary`
    /// and tracked forms sent to `journal` — with the same quantum, malformed
    /// counting and stop semantics as the single-consumer polls. No second
    /// cursor and no decoded-count inference: consumption order is
    /// reservation order for every form. Activation-gated: production H0/H3
    /// call sites keep their polls until the producer wires.
    #[allow(dead_code)]
    pub(crate) fn poll_dispatched_records(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
        journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> bool {
        self.poll_dispatched_quantum(quantum, descriptors, ordinary, journal)
            .backlog
    }

    pub(crate) fn poll_dispatched_quantum(
        &mut self,
        quantum: Option<usize>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        mut ordinary: impl FnMut(DecodedEventRecord) -> ControlFlow<()>,
        mut journal: impl FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> DispatchPoll {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES,
            JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES,
        };
        let mut left = quantum;
        let mut attempted = 0usize;
        loop {
            if left == Some(0) {
                return DispatchPoll {
                    attempted,
                    backlog: true,
                };
            }
            let Some(item) = self.source.next_record() else {
                return DispatchPoll {
                    attempted,
                    backlog: false,
                };
            };
            if let Some(left) = left.as_mut() {
                *left -= 1;
            }
            attempted = attempted.saturating_add(1);
            self.consumed = self.consumed.saturating_add(1);
            let delivered = match item.len() {
                JOURNAL_BEGIN_BYTES
                | JOURNAL_END_FULL_BYTES
                | JOURNAL_END_COMPACT_BYTES
                | JOURNAL_END_LENGTH_BYTES
                | JOURNAL_ABANDON_BYTES => {
                    decode_journal_record(&item, descriptors).and_then(|record| {
                        if let JournalRecord::End(end) = &record {
                            let completed = project_journal_end_payload(end, descriptors)?;
                            note_taken(
                                &self.calls_taken,
                                self.trace_tap.as_ref(),
                                &completed.base.event,
                            );
                            if end.unjournaled() {
                                return Some(ordinary(completed));
                            }
                        }
                        Some(journal(record))
                    })
                }
                _ => decode_object_record(&item, descriptors).map(|record| {
                    note_taken(
                        &self.calls_taken,
                        self.trace_tap.as_ref(),
                        &record.base.event,
                    );
                    ordinary(record)
                }),
            };
            match delivered {
                Some(flow) => {
                    if flow.is_break() {
                        return DispatchPoll {
                            attempted,
                            backlog: true,
                        };
                    }
                }
                None => {
                    self.malformed = self.malformed.saturating_add(1);
                    if let Some(tap) = &self.trace_tap {
                        tap.observe_failure();
                    }
                }
            }
        }
    }

    /// Records rejected by the size or affiliation check so far.
    pub fn malformed(&self) -> u64 {
        self.malformed
    }

    /// Kernel-discarded reservations the retained reader consumed so
    /// far. Drains audit the per-collection delta and refuse seals
    /// that span unaccounted discards.
    pub fn discarded(&self) -> u64 {
        self.source.discarded()
    }

    /// Malformed records since the last delta was taken, advancing the
    /// checkpoint to the current total. With one retained consumer per
    /// session, callers sum these per-poll deltas instead of the
    /// fresh-drain totals they summed before.
    pub fn take_malformed_delta(&mut self) -> u64 {
        let delta = self.malformed.saturating_sub(self.malformed_reported);
        self.malformed_reported = self.malformed;
        delta
    }
}
