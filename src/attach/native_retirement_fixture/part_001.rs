
pub(crate) type Closer = Box<
    dyn FnMut(OwnedLink, super::super::ProducerProgram) -> std::result::Result<(), String> + Send,
>;

struct CollectedLeaf {
    observer: super::super::CollectedFinishQObserverForTest,
    #[expect(dead_code, reason = "held for the life of the fixture")]
    producers: super::super::SessionDrainProducers,
    events: crate::events::EventDrain<crate::events::ScriptedRecords>,
    reads: std::cell::Cell<(usize, usize)>,
    transfers: std::cell::Cell<usize>,
    q: Box<super::super::CollectedFinishQ>,
    begun: Option<Arc<()>>,
}

pub(crate) struct RetirementFixture {
    retirement: NativeRetirement,
    links: Vec<RegisteredLink>,
    retained: BTreeMap<u32, RetainedStaticTarget>,
    pairs: PairBook,
    gaps: Retirements,
    worker: CleanupWorker,
    collected: Option<Box<CollectedLeaf>>,
    deferred_slots: BTreeSet<u32>,
    pub(crate) begins: usize,
    pub(crate) polls: usize,
}

impl RetirementFixture {
    pub(crate) fn new(slots: &[Slot], pins: &PinnedObjects, closer: Closer) -> Self {
        let mut pairs = PairBook::default();
        let mut links = Vec::new();
        let mut retained = BTreeMap::new();
        for slot in slots {
            let held = pins.retain_inventory_target(slot.object).unwrap();
            assert_eq!(
                held.check_unchanged(),
                Ok(true),
                "fixture uses the original actual opened file"
            );
            retained.insert(
                slot.index,
                RetainedStaticTarget {
                    slot: slot.clone(),
                    path: held.attach_path(),
                    abi: held.abi(),
                    held: Some(held),
                },
            );
            for program in ["p11_entry", "p11_return"] {
                links.push(RegisteredLink::MultiUProbe {
                    program,
                    slots: vec![slot.index],
                    fds: vec![File::open("/dev/null").unwrap().into()],
                    registration: pairs.register(),
                });
            }
        }
        Self {
            retirement: NativeRetirement::default(),
            links,
            retained,
            pairs,
            gaps: Retirements::default(),
            worker: CleanupWorker::pre_start_with(
                super::super::cleanup_worker::legacy_test_closer(closer),
                Arc::new(|| std::time::Duration::ZERO),
            ),
            collected: None,
            deferred_slots: BTreeSet::new(),
            begins: 0,
            polls: 0,
        }
    }

    /// Merge single-slot original links into the given shared-Multi
    /// groups (one entry and one return link per group, group order
    /// preserved, original fds kept). Slots outside every group keep
    /// their single-slot links.
    pub(crate) fn combine_slot_groups(&mut self, groups: &[&[u32]]) {
        for program in ["p11_entry", "p11_return"] {
            for group in groups {
                let mut members = Vec::new();
                let mut owned = Vec::new();
                for slot in group.iter() {
                    let found = self.links.iter().position(|link| {
                        let RegisteredLink::MultiUProbe {
                            program: member_program,
                            slots: member_slots,
                            ..
                        } = link
                        else {
                            return false;
                        };
                        *member_program == program
                            && member_slots.len() == 1
                            && member_slots[0] == *slot
                    });
                    let found = found.expect("every grouped slot starts with one single link");
                    let RegisteredLink::MultiUProbe { slots, fds, .. } = self.links.remove(found)
                    else {
                        panic!("actual multi fixture ownership");
                    };
                    members.extend(slots);
                    owned.extend(fds);
                }
                self.links.push(RegisteredLink::MultiUProbe {
                    program,
                    slots: members,
                    fds: owned,
                    registration: self.pairs.register(),
                });
            }
        }
    }

    pub(crate) fn begin(&mut self, selected: &[Slot]) -> Result<Option<RetirementTicket>> {
        self.begins += 1;
        self.retirement.begin_with(
            UProbeScope::AllProcesses,
            false,
            false,
            false,
            selected,
            &mut self.links,
            &mut self.retained,
            &mut self.pairs,
            &mut self.gaps,
            &self.worker,
            |link| match link {
                RegisteredLink::MultiUProbe { fds, .. } => Ok(vec![OwnedLink::Multi(fds)]),
                _ => bail!("unexpected fixture ownership"),
            },
            super::super::pid_continuity::comparable_monotonic_ns,
        )
    }

    pub(crate) fn poll(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        self.polls += 1;
        self.retirement.poll(ticket, &self.worker)
    }

    pub(crate) fn has_slot_link(&self, slot: u32) -> bool {
        super::super::links_cover_slot(&self.links, slot)
    }

    pub(crate) fn blocking(&self) -> bool {
        self.retirement.blocking()
    }

    pub(crate) fn released(&self) -> usize {
        self.worker.progress().released
    }

    pub(crate) fn new_collected(slots: &[Slot], pins: &PinnedObjects, closer: Closer) -> Self {
        let mut native = Self::new(slots, pins, closer);
        let (observer, producers, events) = seal_collected(&mut native, slots);
        assert!(
            observer
                .observe(&producers, None, &events)
                .unwrap()
                .is_none(),
            "count0 without actual STOP cannot mint Q"
        );
        observer.request_stop();
        let q = observer
            .observe(&producers, None, &events)
            .unwrap()
            .expect("the retained original observer sees actual STOP/count0");
        native.collected = Some(Box::new(CollectedLeaf {
            observer,
            producers,
            events,
            reads: std::cell::Cell::new((0, 0)),
            transfers: std::cell::Cell::new(0),
            q: Box::new(q),
            begun: None,
        }));
        native
    }

    pub(crate) fn collected_q(&self) -> Option<&super::super::CollectedFinishQ> {
        self.collected.as_ref().map(|leaf| &*leaf.q)
    }

    pub(crate) fn collected_prepare(
        &mut self,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        let Self {
            retirement,
            links,
            retained,
            pairs,
            worker,
            collected,
            ..
        } = self;
        let Some(leaf) = collected.as_mut() else {
            bail!("retirement fixture has no collected leaf");
        };
        let (events, discovery) = collected_reads(&leaf.observer, &leaf.events, &leaf.reads);
        retirement.prepare_collected_with(
            leaf.observer.retained_owner(),
            &leaf.q,
            UProbeScope::AllProcesses,
            input,
            reserve,
            links,
            retained,
            pairs,
            worker,
            events,
            discovery,
            work,
        )
    }

    pub(crate) fn collected_defer(
        &mut self,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        let Self {
            retirement,
            links,
            retained,
            pairs,
            collected,
            deferred_slots,
            ..
        } = self;
        let Some(leaf) = collected.as_ref() else {
            bail!("retirement fixture has no collected leaf");
        };
        if !leaf.observer.collected_defer_entry_open() {
            bail!(super::DEFER_ENTRY_REFUSAL);
        }
        retirement.defer_collected_with(
            &*leaf.q as *const super::super::CollectedFinishQ as usize,
            input,
            links,
            retained,
            pairs,
            deferred_slots,
            reserve,
            work,
        )
    }

    pub(crate) fn deferred_slots(&self) -> &BTreeSet<u32> {
        &self.deferred_slots
    }

    pub(crate) fn allocation_for_test(&self) -> &Arc<()> {
        self.retirement.allocation_for_test()
    }

    pub(crate) fn collected_begin(
        &mut self,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let Self {
            retirement,
            links,
            retained,
            pairs,
            gaps,
            worker,
            collected,
            deferred_slots,
            begins,
            ..
        } = self;
        let Some(leaf) = collected.as_mut() else {
            bail!("retirement fixture has no collected leaf");
        };
        let (events, discovery) = collected_reads(&leaf.observer, &leaf.events, &leaf.reads);
        let transfers = &leaf.transfers;
        let progress = retirement.begin_collected_with(
            leaf.observer.retained_owner(),
            &leaf.q,
            UProbeScope::AllProcesses,
            ticket,
            links,
            retained,
            pairs,
            gaps,
            worker,
            |link| {
                transfers.set(transfers.get() + 1);
                match link {
                    RegisteredLink::MultiUProbe { fds, .. } => Ok(vec![OwnedLink::Multi(fds)]),
                    _ => bail!("unexpected collected fixture ownership"),
                }
            },
            events,
            discovery,
            deferred_slots,
            work,
        )?;
        if matches!(progress.state, CollectedRetirementState::Pending)
            && !leaf
                .begun
                .as_ref()
                .is_some_and(|begun| Arc::ptr_eq(begun, &ticket.cursor))
        {
            leaf.begun = Some(Arc::clone(&ticket.cursor));
            *begins += 1;
        }
        Ok(progress)
    }

    pub(crate) fn collected_poll(
        &mut self,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let Self {
            retirement,
            worker,
            collected,
            ..
        } = self;
        let Some(leaf) = collected.as_mut() else {
            bail!("retirement fixture has no collected leaf");
        };
        let (events, discovery) = collected_reads(&leaf.observer, &leaf.events, &leaf.reads);
        retirement.poll_collected_with(
            leaf.observer.retained_owner(),
            &leaf.q,
            ticket,
            worker,
            events,
            discovery,
            work,
        )
    }

    pub(crate) fn collected_cancel(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.retirement
            .cancel_collected_with(input, ticket, &self.worker, work)
    }
}

// The collected controls reuse the existing real mmap Q observer and the
// original held-file/FD worker. Harmless FDs are not a prepared BPF Session.
pub(super) struct CollectedRetirementFixture {
    native: RetirementFixture,
    observer: super::super::CollectedFinishQObserverForTest,
    producers: super::super::SessionDrainProducers,
    events: crate::events::EventDrain<crate::events::ScriptedRecords>,
    reads: std::cell::Cell<(usize, usize)>,
    transfers: std::cell::Cell<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OriginalLink {
    pub(super) program: &'static str,
    pub(super) slots: Vec<u32>,
    fds: Vec<std::os::fd::RawFd>,
    pub(super) registration: Option<super::super::pid_continuity::RegistrationId>,
    pub(super) generations: Vec<Option<u64>>,
}

fn seal_collected(
    native: &mut RetirementFixture,
    slots: &[Slot],
) -> (
    super::super::CollectedFinishQObserverForTest,
    super::super::SessionDrainProducers,
    crate::events::EventDrain<crate::events::ScriptedRecords>,
) {
    // Actual PairBook state makes premature invalidation observable. The
    // controlled clock/health leaves confer no process-continuity proof.
    native.pairs.seal(
        &[super::super::pid_continuity::AttachRound {
            slots: slots.iter().map(|slot| slot.index).collect(),
            started_ns: Some(10),
            last_call_ns: Some(20),
        }],
        Some(super::super::pid_continuity::AttachBaseline { loss: 0, fault: 0 }),
        Some(0),
        &native.links,
        &super::super::current_static_sides_from(&native.links),
        &native.retained,
        || Some(30),
    );
    for slot in slots {
        assert_eq!(native.pairs.recorded_generation(slot.index), Some(1));
    }
    let producers = super::super::SessionDrainProducers {
        native: super::super::capture::NativeDomainId::mint(),
        events: crate::events::EventsDomain::test_standin(0xc011),
        // Test fixture: linked, like test_pair, so retirement scenes
        // keep the linked 0.6.0 world (OD33/R-50).
        journal_linked: true,
    };
    let events = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records([vec![0]], 1),
        producers.events.clone(),
    );
    let observer = super::super::CollectedFinishQObserverForTest::new(&producers);
    (observer, producers, events)
}

impl CollectedRetirementFixture {
    pub(super) fn new(slots: &[Slot], pins: &PinnedObjects, closer: Closer) -> Self {
        let mut native = RetirementFixture::new(slots, pins, closer);
        let (observer, producers, events) = seal_collected(&mut native, slots);
        Self {
            native,
            observer,
            producers,
            events,
            reads: std::cell::Cell::new((0, 0)),
            transfers: std::cell::Cell::new(0),
        }
    }

    pub(super) fn observe_q(&self) -> super::super::CollectedFinishQ {
        assert!(
            self.observer
                .observe(&self.producers, None, &self.events)
                .unwrap()
                .is_none(),
            "count0 without actual STOP cannot mint Q"
        );
        self.observer.request_stop();
        self.observer
            .observe(&self.producers, None, &self.events)
            .unwrap()
            .expect("the retained original observer sees actual STOP/count0")
    }

    pub(super) fn observe_q_again(&self) -> super::super::CollectedFinishQ {
        self.observer
            .observe(&self.producers, None, &self.events)
            .unwrap()
            .expect("the retained observer still sees STOP/count0")
    }

    pub(super) fn set_gate_word_for_test(&self, word: u64) {
        self.observer.set_gate_word_for_test(word);
    }

    pub(super) fn defer(
        &mut self,
        q: &super::super::CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        if !self.observer.collected_defer_entry_open() {
            bail!(super::DEFER_ENTRY_REFUSAL);
        }
        self.native.retirement.defer_collected_with(
            q as *const super::super::CollectedFinishQ as usize,
            input,
            &self.native.links,
            &self.native.retained,
            &self.native.pairs,
            &mut self.native.deferred_slots,
            reserve,
            work,
        )
    }

    pub(super) fn deferred_slots(&self) -> &BTreeSet<u32> {
        self.native.deferred_slots()
    }

    pub(super) fn allocation_for_test(&self) -> &Arc<()> {
        self.native.allocation_for_test()
    }

    pub(super) fn has_slot_link(&self, slot: u32) -> bool {
        self.native.has_slot_link(slot)
    }

    pub(super) fn combine_slot_groups(&mut self, groups: &[&[u32]]) {
        self.native.combine_slot_groups(groups);
    }

    /// Terminal-detach emulation: submit every remaining link that avoids
    /// the held slots, and report the submitted slots. Mirrors the
    /// Session terminal take (every remaining link, DetachOrder).
    pub(super) fn submit_terminal_links(&mut self, hold_touching: &BTreeSet<u32>) -> BTreeSet<u32> {
        let mut submitted = BTreeSet::new();
        let mut held = Vec::new();
        let mut owned = Vec::new();
        for original in std::mem::take(&mut self.native.links) {
            if original
                .slots()
                .iter()
                .any(|slot| hold_touching.contains(slot))
            {
                held.push(original);
                continue;
            }
            submitted.extend(original.slots().iter().copied());
            let producer = original.producer();
            let RegisteredLink::MultiUProbe { fds, .. } = original else {
                panic!("real owned fixture FD");
            };
            owned.push((OwnedLink::Multi(fds), producer));
        }
        self.native.links = held;
        let leases = Arc::new(
            self.native
                .retained
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        self.native.worker.submit(owned, leases, DetachOrder);
        submitted
    }

    pub(super) fn prepare(
        &mut self,
        q: &super::super::CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        let (events, discovery) = collected_reads(&self.observer, &self.events, &self.reads);
        self.native.retirement.prepare_collected_with(
            self.observer.retained_owner(),
            q,
            UProbeScope::AllProcesses,
            input,
            reserve,
            &self.native.links,
            &self.native.retained,
            &self.native.pairs,
            &self.native.worker,
            events,
            discovery,
            work,
        )
    }

    pub(super) fn begin(
        &mut self,
        q: &super::super::CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let (events, discovery) = collected_reads(&self.observer, &self.events, &self.reads);
        let transfers = &self.transfers;
        self.native.retirement.begin_collected_with(
            self.observer.retained_owner(),
            q,
            UProbeScope::AllProcesses,
            ticket,
            &mut self.native.links,
            &mut self.native.retained,
            &mut self.native.pairs,
            &mut self.native.gaps,
            &self.native.worker,
            |link| {
                transfers.set(transfers.get() + 1);
                match link {
                    RegisteredLink::MultiUProbe { fds, .. } => Ok(vec![OwnedLink::Multi(fds)]),
                    _ => bail!("unexpected collected fixture ownership"),
                }
            },
            events,
            discovery,
            &self.native.deferred_slots,
            work,
        )
    }

    pub(super) fn poll(
        &mut self,
        q: &super::super::CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let (events, discovery) = collected_reads(&self.observer, &self.events, &self.reads);
        self.native.retirement.poll_collected_with(
            self.observer.retained_owner(),
            q,
            ticket,
            &self.native.worker,
            events,
            discovery,
            work,
        )
    }

    pub(super) fn poll_with_worker(
        &mut self,
        q: &super::super::CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        worker: &CleanupWorker,
    ) -> Result<RetirementProgress> {
        let (events, discovery) = collected_reads(&self.observer, &self.events, &self.reads);
        self.native.retirement.poll_collected_with(
            self.observer.retained_owner(),
            q,
            ticket,
            worker,
            events,
            discovery,
            1,
        )
    }

    pub(super) fn worker(&self) -> &CleanupWorker {
        &self.native.worker
    }

    pub(super) fn reads_and_transfers(&self) -> ((usize, usize), usize) {
        (self.reads.get(), self.transfers.get())
    }

    pub(super) fn native_counts(&self) -> (usize, usize, usize, usize) {
        let p = self.native.worker.progress();
        (p.total, p.attempted, p.released, p.uncertain)
    }

    pub(super) fn original_links(&self) -> Vec<OriginalLink> {
        use std::os::fd::AsRawFd as _;
        self.native
            .links
            .iter()
            .map(|link| match link {
                RegisteredLink::MultiUProbe {
                    program,
                    slots,
                    fds,
                    registration,
                } => OriginalLink {
                    program,
                    slots: slots.clone(),
                    fds: fds.iter().map(|fd| fd.ask(File::as_raw_fd).unwrap()).collect(),
                    registration: *registration,
                    generations: slots
                        .iter()
                        .map(|slot| self.native.pairs.recorded_generation(*slot))
                        .collect(),
                },
                _ => panic!("unexpected original fixture link"),
            })
            .collect()
    }

    pub(super) fn retained_slots(&self) -> Vec<Slot> {
        self.native
            .retained
            .values()
            .map(|target| target.slot.clone())
            .collect()
    }

    pub(super) fn original_file(&self) -> std::sync::Weak<File> {
        let file = self
            .native
            .retained
            .first_key_value()
            .unwrap()
            .1
            .retirement_lease()
            .unwrap();
        Arc::downgrade(&file)
    }

    pub(super) fn remaining_records(&self) -> (usize, usize) {
        (
            self.events.source().remaining(),
            self.observer.discovery_remaining(),
        )
    }

    pub(super) fn append_after_q(&mut self) {
        self.events.source_mut().push_record(vec![1]);
    }

    pub(super) fn join(&mut self) -> super::super::cleanup_worker::CleanupReceipt {
        self.native.worker.join()
    }

    pub(super) fn try_join(&mut self) -> Option<super::super::cleanup_worker::CleanupReceipt> {
        self.native.worker.try_join()
    }
}

fn collected_reads<'a>(
    observer: &'a super::super::CollectedFinishQObserverForTest,
    events: &'a crate::events::EventDrain<crate::events::ScriptedRecords>,
    reads: &'a std::cell::Cell<(usize, usize)>,
) -> (
    impl FnOnce() -> Result<crate::events::EventsConsumptionCut> + 'a,
    impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions> + 'a,
) {
    (
        move || {
            let (e, d) = reads.get();
            reads.set((e + 1, d));
            events
                .consumption_cut()
                .map_err(|reason| anyhow::anyhow!("original EVENTS cut refused: {reason:?}"))
        },
        move || {
            let (e, d) = reads.get();
            reads.set((e, d + 1));
            Ok(crate::events::discovery_drain_positions(
                observer.discovery_drain(),
            ))
        },
    )
}

// Lifecycle controls share the same original registry/worker, never a new Q.
impl CollectedRetirementFixture {
    pub(super) fn cancel(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.native
            .retirement
            .cancel_collected_with(input, ticket, &self.native.worker, work)
    }

    pub(super) fn foreground_backing_items(&self) -> usize {
        self.native
            .retirement
            .collected
            .as_ref()
            .map_or(0, |cursor| {
                cursor.rows.len()
                    + cursor.choices.len()
                    + cursor.chunks.len()
                    + cursor.tickets.len()
                    + cursor.buckets.iter().map(Vec::len).sum::<usize>()
            })
    }

    pub(super) fn recorded_generation(&self, slot: u32) -> Option<u64> {
        self.native.pairs.recorded_generation(slot)
    }

    pub(super) fn blocking(&self) -> bool {
        self.native.retirement.blocking()
    }

    pub(super) fn combine_original_groups(&mut self) {
        let mut grouped = Vec::new();
        for program in ["p11_entry", "p11_return"] {
            let mut members = Vec::new();
            let mut owned = Vec::new();
            let mut index = 0;
            while index < self.native.links.len() {
                if self.native.links[index].producer()
                    == super::super::ProducerProgram::UProbe(program)
                {
                    let RegisteredLink::MultiUProbe { slots, fds, .. } =
                        self.native.links.remove(index)
                    else {
                        panic!("actual multi fixture ownership")
                    };
                    members.extend(slots);
                    owned.extend(fds);
                } else {
                    index += 1;
                }
            }
            grouped.push(RegisteredLink::MultiUProbe {
                program,
                slots: members,
                fds: owned,
                registration: self.native.pairs.register(),
            });
        }
        assert!(self.native.links.is_empty());
        self.native.links = grouped;
    }
}

type TestPreflightCheckpoint = (
    std::mem::Discriminant<PreflightPhase>,
    bool,
    usize,
    usize,
    usize,
    usize,
    [usize; 10],
);

impl CollectedRetirementFixture {
    pub(super) fn preflight_checkpoint(&self) -> Option<TestPreflightCheckpoint> {
        self.native.retirement.preflight.as_ref().map(|preflight| {
            (
                std::mem::discriminant(&preflight.phase),
                preflight.sizing.base,
                preflight.sizing.name,
                preflight.bytes,
                preflight.backing,
                preflight.high,
                preflight.ranks,
            )
        })
    }

    pub(super) fn preflight_at_input_coverage(&self) -> bool {
        self.native
            .retirement
            .preflight
            .as_ref()
            .is_some_and(|preflight| matches!(preflight.phase, PreflightPhase::InputCovered))
    }

    pub(super) fn preflight_at_admission(&self) -> bool {
        self.native
            .retirement
            .preflight
            .as_ref()
            .is_some_and(|preflight| matches!(preflight.phase, PreflightPhase::Admit))
    }

    pub(super) fn cursor_phase(&self) -> Option<std::mem::Discriminant<CollectedPhase>> {
        self.native
            .retirement
            .collected
            .as_ref()
            .map(|cursor| std::mem::discriminant(&cursor.phase))
    }

    // Fault injection uses actual move-only leases; no scalar lease mint or
    // production setter exposes the retained input's private payment.
    pub(super) fn replace_taken_input_storage(
        &mut self,
        storage: crate::semantics_edge::resources::ResourceLease,
    ) -> crate::semantics_edge::resources::ResourceLease {
        std::mem::replace(
            &mut self
                .native
                .retirement
                .collected
                .as_mut()
                .unwrap()
                .input
                .as_mut()
                .unwrap()
                .storage,
            storage,
        )
    }
}
