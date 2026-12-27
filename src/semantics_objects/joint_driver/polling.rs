//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    pub(super) fn observe_fault(
        &mut self,
        reading: Result<u64, FaultReadError>,
    ) -> Result<(), FaultReadError> {
        let reading = reading.and_then(|epoch| {
            if epoch > u64::from(u32::MAX) {
                Err(FaultReadError::Saturated)
            } else {
                Ok(epoch)
            }
        });
        match reading {
            Ok(epoch) => {
                // Retain the first observed change even if a later read
                // returns to the original value. Never heal a broken chain.
                if self.audit.fault_after == self.audit.fault_before {
                    self.audit.fault_after = epoch;
                }
                Ok(())
            }
            Err(error) => {
                if self.audit.fault_error.is_none() || error == FaultReadError::Saturated {
                    self.audit.fault_error = Some(error);
                }
                Err(error)
            }
        }
    }

    pub(super) fn observe_counters(&mut self, malformed: u64, discarded: u64) {
        fn advance(previous: &mut u64, total: &mut u64, current: u64) -> bool {
            let delta = current.checked_sub(*previous);
            let accumulated = delta.and_then(|delta| total.checked_add(delta));
            let failed = *previous == u64::MAX || current == u64::MAX || accumulated.is_none();
            if let Some(accumulated) = accumulated {
                *total = accumulated;
            }
            *previous = current;
            failed
        }
        self.audit.counter_error |= advance(
            &mut self.malformed_seen,
            &mut self.audit.malformed_delta,
            malformed,
        );
        self.audit.counter_error |= advance(
            &mut self.discarded_seen,
            &mut self.audit.discarded_delta,
            discarded,
        );
    }

    /// Continue the SAME allocation before completed-call H0 delivery. Work
    /// is bounded independently from total custody, including failed decode
    /// attempts. A full quantum refuses without asking the cursor for N+1.
    #[cfg(test)]
    pub(crate) fn continue_collect<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.continue_collect_inner(drain, descriptors, work, fault, producers, None)
    }

    #[cfg(test)]
    pub(crate) fn continue_collect_with_adapter<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        adapter: &mut JournalAdapter,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        if self.ledger_generation.is_none() || self.ledger_generation != adapter.ledger.generation()
        {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        if !adapter.bind_resource_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        self.continue_collect_inner(
            drain,
            descriptors,
            work,
            fault,
            producers,
            Some((
                &mut adapter.ledger,
                adapter.staged.open(),
                producers,
                adapter.taint.tainted_images(),
                adapter.taint.derived_absent(),
            )),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)] // Existing cursor plus its one retained resource owner.
    pub(super) fn continue_collect_inner<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        resources: Option<ResourceContext<'_>>,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        if !self.matches_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if drain.domain_id() != self.audit.drain_domain {
            return Err(RawQuantumRefusal::ForeignDrain);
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
        Ok(self.poll_slice(
            drain,
            descriptors,
            work.min(self.capacity - self.attempted),
            fault,
            resources,
        ))
    }

    pub(super) fn poll_slice<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        resources: Option<ResourceContext<'_>>,
    ) -> crate::events::DispatchPoll {
        self.poll_slice_using(
            drain,
            descriptors,
            work,
            fault,
            resources,
            |drain, rows, work, ordinary, journal| {
                Ok(drain.poll_dispatched_quantum(Some(work), rows, ordinary, journal))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn poll_slice_using<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        mut resources: Option<ResourceContext<'_>>,
        read: impl FnOnce(
            &mut EventDrain<S>,
            &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
            usize,
            &mut dyn FnMut(DecodedEventRecord) -> ControlFlow<()>,
            &mut dyn FnMut(JournalRecord) -> ControlFlow<()>,
        ) -> anyhow::Result<crate::events::DispatchPoll>,
    ) -> crate::events::DispatchPoll {
        let ordered = RefCell::new(&mut self.ordered);
        let ordinary = RefCell::new(&mut self.ordinary);
        let h0_origins = RefCell::new(&mut self.h0_origins);
        let invocations = &mut self.invocations;
        let resource_refused = &mut self.resource_refused;
        let journal_count = Cell::new(0u64);
        let ordinary_wire_count = Cell::new(0u64);
        let mut deliver_ordinary = |record| {
            let index = ordered.borrow().len();
            h0_origins.borrow_mut().push(H0Origin {
                wire_index: index,
                allocation: None,
                quiet: false,
            });
            ordinary.borrow_mut().push(record);
            ordered
                .borrow_mut()
                .push(JournalIngestItem::Ordinary(record));
            ordinary_wire_count.set(ordinary_wire_count.get() + 1);
            ControlFlow::Continue(())
        };
        let mut deliver_journal = |record| {
            let index = ordered.borrow().len();
            let resource =
                resources
                    .as_mut()
                    .and_then(|(ledger, open, producers, tainted, absent)| {
                        Self::resource_for_record(
                            &record,
                            invocations,
                            ledger,
                            open,
                            producers,
                            tainted,
                            absent,
                            resource_refused,
                        )
                    });
            if let JournalRecord::End(end) = &record {
                // Dispatch already validated and observed this completed
                // payload. Its H0 copy is not a second wire item or tap.
                if let Some(mut completed) =
                    crate::events::project_journal_end_payload(end, descriptors)
                {
                    completed.joint_resource = resource;
                    h0_origins.borrow_mut().push(H0Origin {
                        wire_index: index,
                        allocation: None,
                        quiet: false,
                    });
                    ordinary.borrow_mut().push(completed);
                }
            }
            ordered
                .borrow_mut()
                .push(JournalIngestItem::Journal(record));
            journal_count.set(journal_count.get() + 1);
            ControlFlow::Continue(())
        };
        let before_malformed = drain.malformed();
        let read_result = read(
            drain,
            descriptors,
            work,
            &mut deliver_ordinary,
            &mut deliver_journal,
        );
        let poll = match read_result {
            Ok(poll) => poll,
            Err(_) => {
                // BUSY/error before a terminal cut is an irreversible audit
                // failure; retain every original already collected for disposal.
                self.audit.counter_error = true;
                crate::events::DispatchPoll {
                    attempted: (journal_count.get()
                        + ordinary_wire_count.get()
                        + drain.malformed().saturating_sub(before_malformed))
                        as usize,
                    backlog: true,
                }
            }
        };
        self.attempted += poll.attempted;
        self.audit.ingested += journal_count.get();
        self.audit.ordinary += ordinary_wire_count.get();
        self.observe_counters(drain.malformed(), drain.discarded());
        let _ = self.observe_fault(fault.fault_epoch());
        poll
    }

    #[allow(clippy::too_many_arguments)] // Collection borrows each retained owner separately.
    pub(super) fn resource_for_record(
        record: &JournalRecord,
        invocations: &mut Vec<RawInvocation>,
        ledger: &mut StagingLedger,
        open: &BTreeMap<JournalNativeKey, OpenEntry>,
        producers: &SessionDrainProducers,
        tainted: &BTreeSet<(u64, u64)>,
        absent: &BTreeMap<((u64, u64), JournalNativeKey), u32>,
        refused: &mut bool,
    ) -> Option<JointResourceOrigin> {
        let key = match record {
            JournalRecord::Begin(begin) => (begin.thread(), begin.sequence()),
            JournalRecord::End(end) => (end.thread(), end.sequence()),
            JournalRecord::Abandon(abandon) => (abandon.thread(), abandon.sequence()),
        };
        let current = invocations
            .iter()
            .position(|entry| (entry.begin.thread(), entry.begin.sequence()) == key);
        if let JournalRecord::Begin(begin) = record {
            if let Some(at) = current {
                invocations[at].poisoned = true;
                *refused = true;
                return None;
            }
            // A retained BEGIN is an original observation, never permission
            // to merge a newly presented duplicate with that observation.
            if open.contains_key(&key) || invocations.len() == invocations.capacity() {
                *refused = true;
                return None;
            }
            match ledger.reserve_raw(producers) {
                Ok(reservation) => invocations.push(RawInvocation {
                    begin: *begin,
                    reservation,
                    terminal: false,
                    poisoned: false,
                    owns_raw: true,
                }),
                Err(_) => *refused = true,
            }
            return None;
        }
        let at = match current {
            Some(at) => at,
            None => {
                let Some(entry) = open.get(&key) else {
                    // A terminal whose BEGIN the journal deliberately
                    // released grants no resource but never refuses: a
                    // tainted image's refused BEGIN or a disposed
                    // unclaimable original. Ingest already disposes
                    // the terminal as expected-absent; refusing here
                    // would void the whole collection
                    // (ResourceUnavailable) for image-local noise.
                    // Under exit churn that voids every pass and no
                    // birth ever seals. A descriptor-bearing END whose
                    // function contradicts its release record is new
                    // contradiction evidence, not expected fallout: it
                    // refuses like an unreleased terminal (the journal
                    // taints with EndBeginMismatch). Matching and
                    // descriptor-less terminals still dispose.
                    let image = match record {
                        JournalRecord::End(end) => {
                            let base = end.payload_base();
                            (base.event.image.task_cookie, base.event.image.exec_id)
                        }
                        JournalRecord::Abandon(abandon) => {
                            (abandon.image_cookie(), abandon.image_exec())
                        }
                        JournalRecord::Begin(_) => {
                            unreachable!("begin records return above")
                        }
                    };
                    if tainted.contains(&image) {
                        return None;
                    }
                    if let Some(released) = absent.get(&(image, key)) {
                        let mismatch = match record {
                            JournalRecord::End(end) => {
                                end_tail_function(end).is_some_and(|carried| carried != *released)
                            }
                            _ => false,
                        };
                        if !mismatch {
                            return None;
                        }
                    }
                    *refused = true;
                    return None;
                };
                let Some(reservation) = entry.raw_resource else {
                    *refused = true;
                    return None;
                };
                if entry.end.is_some()
                    || entry.abandon.is_some()
                    // END after an ordinary return violates never-both.
                    // ABANDON-9 instead disposes that exact retained return;
                    // it borrows the existing reservation without a Raw role.
                    || (matches!(record, JournalRecord::End(_))
                        && entry.corroborated_return.is_some())
                    || invocations.len() == invocations.capacity()
                    || !ledger.matches_reservation(&reservation)
                {
                    *refused = true;
                    return None;
                }
                invocations.push(RawInvocation {
                    begin: entry.begin,
                    reservation,
                    terminal: false,
                    poisoned: false,
                    owns_raw: false,
                });
                invocations.len() - 1
            }
        };
        let entry = &mut invocations[at];
        if entry.terminal || entry.poisoned || !ledger.matches_reservation(&entry.reservation) {
            *refused = true;
            entry.poisoned = true;
            return None;
        }
        entry.terminal = true;
        let JournalRecord::End(end) = record else {
            return None;
        };
        if entry.begin.no_end() || !end_agrees_with_begin(&entry.begin, end) {
            *refused = true;
            entry.poisoned = true;
            return None;
        }
        Some(JointResourceOrigin {
            reservation: entry.reservation,
            native: producers.native_domain(),
            events: producers.events_id(),
            invocation: key,
        })
    }
}
