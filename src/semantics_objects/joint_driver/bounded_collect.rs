//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    pub(crate) fn birth_cut(&self) -> Option<&super::super::JournalBirthCut> {
        self.cuts.as_ref().map(|cuts| &cuts.birth)
    }

    /// Where this quantum's calls began, once it holds one: all its calls are
    /// judged together, so it must not grow across skipped hooks.
    pub(crate) fn calls_began_at(&self) -> Option<usize> {
        let cuts = self.cuts.as_ref()?;
        (!self.ordinary.is_empty()).then(|| cuts.start.consumed())
    }

    /// Whether every record up to the final read position was read.
    pub(crate) fn ends_at_q(&self, q: &crate::attach::CollectedFinishQ) -> bool {
        let end = self.cuts.as_ref().and_then(|cuts| cuts.end.as_ref());
        end.is_some_and(|end| q.events_at_bound(end))
    }

    /// The production cursor-bound collector.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_bounded_with_adapter<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        stop: Option<EventsStop>,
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
        stop: Option<EventsStop>,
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
                adapter.staged.open(),
                producers,
                adapter.taint.tainted_images(),
                adapter.taint.derived_absent(),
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
                    adapter.staged.open(),
                    producers,
                    adapter.taint.tainted_images(),
                    adapter.taint.derived_absent(),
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

    pub(super) fn read_bounded_slice<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        rows: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        stop: Option<EventsStop>,
        ordinary: &mut dyn FnMut(DecodedEventRecord) -> ControlFlow<()>,
        journal: &mut dyn FnMut(JournalRecord) -> ControlFlow<()>,
    ) -> anyhow::Result<crate::events::DispatchPoll> {
        let Some(stop) = stop else {
            return Ok(drain.poll_dispatched_quantum(Some(work), rows, ordinary, journal));
        };
        let delivered = Cell::new(0usize);
        let malformed = drain.malformed();
        let (stop, last) = match stop {
            EventsStop::AtQ(stop) => (stop, true),
            EventsStop::Checked(stop) => (stop, false),
        };
        let polled = crate::events::poll_dispatched_records_to_position(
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
        );
        let (post_stop, backlog) = match polled {
            // The producers still run: a record may be reserved and not yet
            // written, and more records may follow.
            Err(error) if !last && error.is::<crate::events::BoundedDrainError>() => (false, false),
            polled => polled?,
        };
        anyhow::ensure!(!(last && post_stop), "records beyond original terminal cut");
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
        stop: Option<EventsStop>,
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
                adapter.staged.open(),
                producers,
                adapter.taint.tainted_images(),
                adapter.taint.derived_absent(),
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

    pub(super) fn storage_bytes(limit: usize) -> usize {
        // All four arrays coexist. reserve_exact requests capacity once;
        // callbacks never grow them. Include each allocation's padding.
        limit
            * (size_of::<JournalIngestItem>()
                + size_of::<DecodedEventRecord>()
                + size_of::<H0Origin>())
            + limit.min(super::super::MAX_UNSETTLED_STAGED) * size_of::<RawInvocation>()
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
}
