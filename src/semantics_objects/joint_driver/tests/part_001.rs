
    struct FaultProbe(Cell<u64>);
    impl FaultEpoch for FaultProbe {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let epoch = self.0.get();
            self.0.set(epoch + 1);
            Ok(epoch)
        }
    }

    pub(super) fn producers(events: &EventsDomain) -> SessionDrainProducers {
        SessionDrainProducers::test_pair(NativeDomainId::mint(), events.clone())
    }

    pub(super) struct SteadyFault(pub(super) Cell<Option<FaultReadError>>);
    impl FaultEpoch for SteadyFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            self.0.get().map_or(Ok(7), Err)
        }
    }

    /// Records that a test adds while the drain already exists.
    struct ArrivingRecords {
        queue: std::rc::Rc<RefCell<std::collections::VecDeque<Vec<u8>>>>,
        taken: usize,
    }
    impl ArrivingRecords {
        fn new(queue: &std::rc::Rc<RefCell<std::collections::VecDeque<Vec<u8>>>>) -> Self {
            Self {
                queue: queue.clone(),
                taken: 0,
            }
        }
    }
    impl RecordSource for ArrivingRecords {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            let record = self.queue.borrow_mut().pop_front();
            self.taken += usize::from(record.is_some());
            record
        }
    }
    impl BoundedRecordSource for ArrivingRecords {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.taken * 8,
                producer: (self.taken + self.queue.borrow().len()) * 8,
                capacity: 65_536,
            }
        }
        fn consumer(&self) -> usize {
            self.taken * 8
        }
        fn bounded_record(
            &mut self,
            _stop: usize,
        ) -> anyhow::Result<crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>>
        {
            Err::<crate::events::BoundedRecord<Vec<u8>>, _>(anyhow::anyhow!(
                "these tests set no stop position"
            ))
        }
    }

    fn resource_adapter(pool: &SemanticResourcePool) -> JournalAdapter {
        JournalAdapter::with_ledger(
            crate::semantics_objects::journal::JournalLimits::policy(),
            StagingLedger::with_resources(pool.reserver()),
        )
    }

    /// The overload allowlist, pinned per refusal: resource exhaustion
    /// and transient staging contention type as overload; every
    /// ownership, cursor, sequencing and proof refusal stays internal.
    /// The classifier match is exhaustive, so a new variant fails to
    /// compile until it picks a side; this table then pins the choice.
    #[test]
    fn raw_quantum_refusal_overload_shape_table() {
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        let resource = RawQuantumRefusal::Resource(SemanticResourceRefusal {
            limit_bytes: 1,
            requested_bytes: 2,
        });
        let cases: &[(RawQuantumRefusal, bool)] = &[
            (RawQuantumRefusal::Capacity, true),
            (RawQuantumRefusal::Allocation, true),
            (resource, true),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::Full,
                ),
                true,
            ),
            (RawQuantumRefusal::Admission, true),
            (RawQuantumRefusal::ForeignDescriptors, false),
            (RawQuantumRefusal::ForeignDrain, false),
            (RawQuantumRefusal::ForeignCapture, false),
            (RawQuantumRefusal::ForeignLedger, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::ReplayRefused,
                ),
                false,
            ),
            (RawQuantumRefusal::DrainUnbound, false),
            (RawQuantumRefusal::H0Active, false),
            (RawQuantumRefusal::H0Undelivered, false),
            (RawQuantumRefusal::IdentityExhausted, false),
            (RawQuantumRefusal::InvalidLimit, false),
            (RawQuantumRefusal::StaleFrontier, false),
            (RawQuantumRefusal::DispositionMismatch, false),
            (RawQuantumRefusal::H3Undisposed, false),
            (RawQuantumRefusal::ClosureStale, false),
            (RawQuantumRefusal::Stopped, false),
            (
                RawQuantumRefusal::Cut(crate::semantics_objects::journal::BirthCutRefusal::Gap),
                false,
            ),
            (
                RawQuantumRefusal::Cursor(crate::events::EventsCutRefusal::Exhausted),
                false,
            ),
            (
                RawQuantumRefusal::Fault(
                    crate::semantics_objects::journal::FaultReadError::Unreadable,
                ),
                false,
            ),
        ];
        assert_eq!(cases.len(), 23, "one row per refusal variant");
        for (refusal, overload) in cases {
            assert_eq!(
                refusal.is_overload_shaped(),
                *overload,
                "overload shape of {}",
                refusal.code()
            );
        }
    }

    /// The owner-refusal set is pinned: exactly the `validate_owner`
    /// refusals re-raise untouched through the D2 wrapper. The
    /// classifier match is exhaustive, so a new variant fails to
    /// compile until it picks a side; this table then pins the choice.
    #[test]
    fn raw_quantum_refusal_owner_table() {
        use crate::semantics_edge::resources::SemanticResourceRefusal;
        let resource = RawQuantumRefusal::Resource(SemanticResourceRefusal {
            limit_bytes: 1,
            requested_bytes: 2,
        });
        let cases: &[(RawQuantumRefusal, bool)] = &[
            (RawQuantumRefusal::ForeignCapture, true),
            (RawQuantumRefusal::ForeignLedger, true),
            (RawQuantumRefusal::StaleFrontier, true),
            (RawQuantumRefusal::ForeignDescriptors, false),
            (RawQuantumRefusal::ForeignDrain, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::ReplayRefused,
                ),
                false,
            ),
            (RawQuantumRefusal::DrainUnbound, false),
            (RawQuantumRefusal::Capacity, false),
            (RawQuantumRefusal::Allocation, false),
            (resource, false),
            (
                RawQuantumRefusal::Ledger(
                    crate::semantics_objects::journal::ledger::LedgerRefusal::Full,
                ),
                false,
            ),
            (RawQuantumRefusal::Admission, false),
            (RawQuantumRefusal::H0Active, false),
            (RawQuantumRefusal::H0Undelivered, false),
            (RawQuantumRefusal::IdentityExhausted, false),
            (RawQuantumRefusal::InvalidLimit, false),
            (RawQuantumRefusal::DispositionMismatch, false),
            (RawQuantumRefusal::H3Undisposed, false),
            (RawQuantumRefusal::ClosureStale, false),
            (RawQuantumRefusal::Stopped, false),
            (
                RawQuantumRefusal::Cut(crate::semantics_objects::journal::BirthCutRefusal::Gap),
                false,
            ),
            (
                RawQuantumRefusal::Cursor(crate::events::EventsCutRefusal::Exhausted),
                false,
            ),
            (
                RawQuantumRefusal::Fault(
                    crate::semantics_objects::journal::FaultReadError::Unreadable,
                ),
                false,
            ),
        ];
        assert_eq!(cases.len(), 23, "one row per refusal variant");
        for (refusal, owner) in cases {
            assert_eq!(
                refusal.is_owner_refusal(),
                *owner,
                "owner shape of {}",
                refusal.code()
            );
        }
    }

    #[test]
    fn joint_raw_quantum_rejects_equal_id_foreign_producers() {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xb221);
        let retained = producers(&events);
        let equal_id_foreign = SessionDrainProducers::test_pair(
            retained.native_domain(),
            EventsDomain::test_standin(events.id()),
        );
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
        let raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &rows,
            4,
            None,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert!(raw.matches_producers(&retained.clone()));
        assert!(
            !raw.matches_producers(&equal_id_foreign),
            "an equal map ID cannot replace the original producer allocation"
        );
        assert_eq!(
            raw.ready_for_ingest(&adapter, &equal_id_foreign),
            Err(RawQuantumRefusal::ForeignCapture)
        );
        assert_eq!(
            raw.ready_for_ingest(&adapter, &retained),
            Err(RawQuantumRefusal::H0Undelivered)
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert_eq!(adapter.consumed_through_for_test(), 0);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn joint_bound_continuation_keeps_original_cut_and_rejects_foreign_cursor() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xb113);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 2),
            events.clone(),
        );
        let mut raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &rows,
            4,
            None,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let original = raw.birth_cut().unwrap().clone();
        let capacities = raw.retained_capacities();
        let mut foreign =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        assert_eq!(
            raw.continue_bounded_with_adapter(
                &mut foreign,
                &rows,
                1,
                None,
                &fault,
                &retained,
                &mut adapter
            ),
            Err(RawQuantumRefusal::ForeignDrain)
        );
        assert_eq!(
            foreign.source().remaining(),
            1,
            "same map allocation is not the original cursor"
        );
        drain.source_mut().push_record(end.to_vec());
        let stop = crate::events::event_drain_positions(&drain).producer;
        let poll = raw
            .continue_bounded_with_adapter(
                &mut drain,
                &rows,
                1,
                Some(EventsStop::AtQ(stop)),
                &fault,
                &retained,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(poll.attempted, 1);
        assert_eq!(raw.ordered.len(), 2);
        assert_eq!(raw.ordinary.len(), 1);
        assert_eq!(raw.retained_capacities(), capacities);
        assert!(raw.birth_cut().unwrap().same_stream(&original));
        assert_eq!(raw.birth_cut().unwrap().ordinal, original.ordinal);
        assert!(
            raw.cuts
                .as_ref()
                .unwrap()
                .end
                .as_ref()
                .unwrap()
                .is_drained()
        );
        assert!(!raw.collection_failed());
    }

    #[test]
    fn joint_resource_1024_original_origins_share_all_five_roles_without_growth() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begins: Vec<_> = (1..=1_024)
            .map(|thread| begin_bytes(thread, 1, function_id("C_Sign"), 0))
            .collect();
        let records = begins.iter().map(|begin| begin.to_vec()).chain(
            begins
                .iter()
                .map(|begin| end_bytes_absent(begin, 0, ENTRY_NS + 100).to_vec()),
        );
        let events = EventsDomain::test_standin(0xf101);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 2_048), events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut quantum = RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &fault, &retained, |bytes| pool.reserve(bytes), &mut adapter)
        .unwrap();
        assert_eq!(adapter.ledger.census(), 1_024);
        let (poll, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            quantum
                .continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1_024,
                    &fault,
                    &retained,
                    &mut adapter,
                )
                .unwrap()
        });
        assert_eq!(poll.attempted, 1_024);
        assert_eq!(allocations, 0);
        assert!(!quantum.resource_refused);
        let ((), allocations, _) = crate::test_alloc::count_allocs_during(|| {
            for (index, completed) in quantum.ordinary.iter().enumerate() {
                let origin = completed
                    .joint_resource
                    .as_ref()
                    .expect("same original END");
                assert!(origin.matches_producers(&retained));
                assert_eq!(origin.invocation, (index as u64 + 1, 1));
                let ticket = index as u64 + 1;
                adapter
                    .ledger
                    .charge_h8open_from_raw(ticket, 100, origin.reservation())
                    .unwrap();
                let h8 = adapter.ledger.h8_reservation(ticket).unwrap();
                adapter
                    .ledger
                    .charge_model_from_open(ticket, 200, &h8)
                    .unwrap();
                let staged = adapter
                    .ledger
                    .charge_collected(retained.native_domain(), ticket, 300, Some(origin))
                    .unwrap();
                adapter
                    .ledger
                    .mint_keyassoc_from_stage(400, Some(&staged))
                    .unwrap();
            }
        });
        assert_eq!(allocations, 0);
        assert_eq!(adapter.ledger.census(), 1_024);
        assert_eq!(adapter.ledger.staged(), 1_024);
        assert_eq!(quantum.audit.ingested, 2_048);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(drain.source().remaining(), 0);
        // This is actual collector + actual pool/role bookkeeping. It does
        // not pretend to run H0 admission, C2, model/container allocation or
        // native Session completion; those retain separate positive gates.
    }

    #[test]
    fn joint_resource_4097_refuses_before_member_allocation_and_preserves_wire_audit() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begins: Vec<_> = (1..=4_097)
            .map(|thread| begin_bytes(thread, 1, function_id("C_Sign"), 0))
            .collect();
        // Eight ends ride behind the refused begin: the drain continues
        // past the refusal and pairs across the quantum boundary. (One
        // quantum attempts at most 4,096 records, so the 4,097-begins
        // intake spans two quanta.)
        let records = begins.iter().map(|begin| begin.to_vec()).chain(
            begins[..8]
                .iter()
                .map(|begin| end_bytes_absent(begin, 0, ENTRY_NS + 100).to_vec()),
        );
        let events = EventsDomain::test_standin(0xf102);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 4_105), events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut first = RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &fault, &retained, |bytes| pool.reserve(bytes), &mut adapter)
        .unwrap();
        for _ in 0..3 {
            first
                .continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1_024,
                    &fault,
                    &retained,
                    &mut adapter,
                )
                .unwrap();
        }
        assert_eq!(adapter.ledger.census(), 4_096);
        let (_, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            let second = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4_096,
                &fault,
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(second.resource_refused);
            assert_eq!(
                second.ordinary.len(),
                8,
                "ends pair across the quantum boundary"
            );
            assert_eq!(second.audit.ingested, 9);
            assert_eq!(second.audit.malformed_delta, 0);
            assert_eq!(second.audit.discarded_delta, 0);
            assert!(!second.audit.counter_error);
        });
        // Four constructor vec reserves; the refused begin and the eight
        // ends allocate nothing.
        assert_eq!(allocations, 4);
        assert_eq!(adapter.ledger.census(), 4_096);
        assert_eq!(first.ordinary.len(), 0);
        assert_eq!(first.audit.ingested, 4_096);
        assert_eq!(drain.source().remaining(), 0);
    }

    #[test]
    fn joint_resource_duplicate_and_mismatched_terminals_mint_no_additional_origin() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        for mismatch in [false, true] {
            let mut begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
            let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
            if mismatch {
                // Keep two independently valid records, but change the
                // original BEGIN's repeated session evidence.
                begin[80..88].copy_from_slice(&7u64.to_le_bytes());
            }
            let events = EventsDomain::test_standin(0xf103);
            let retained = producers(&events);
            let mut drain = EventDrain::over_domain(
                ScriptedRecords::records([begin.to_vec(), end.to_vec(), end.to_vec()], 3),
                events,
            );
            let pool = SemanticResourcePool::default();
            let mut adapter = resource_adapter(&pool);
            let quantum = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                4,
                &SteadyFault(Cell::new(None)),
                &retained,
                |bytes| pool.reserve(bytes),
                &mut adapter,
            )
            .unwrap();
            assert!(quantum.resource_refused);
            assert_eq!(quantum.ordinary.len(), 2);
            assert_eq!(quantum.ordinary[0].joint_resource.is_some(), !mismatch);
            assert!(quantum.ordinary[1].joint_resource.is_none());
            assert_eq!(adapter.ledger.census(), 1);
            assert_eq!(quantum.audit.malformed_delta, 0);
        }
    }

    #[test]
    fn joint_resource_tainted_cross_quantum_terminal_grants_nothing_without_refusal() {
        // KEYROWS-CHURN R2: a tainted image's BEGIN is refused at ingest
        // and never opens; when its cross-quantum END arrives (a
        // short-lived process's exit terminal), collection grants no
        // resource but must NOT refuse. Refusing voids the whole
        // collection (ResourceUnavailable) for image-local noise the
        // journal already disposes as expected-absent — under exit
        // churn this voids every pass and no birth ever seals.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf103);
        let retained = producers(&events);
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        adapter.refuse_other_caller_image((COOKIE, EXEC));
        assert!(adapter.image_refused((COOKIE, EXEC)));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!first.resource_refused);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !second.resource_refused,
            "a tainted image's terminal must not void the collection"
        );
        assert_eq!(second.ordinary.len(), 1);
        assert!(second.ordinary[0].joint_resource.is_none());
    }

    #[test]
    fn joint_resource_tainted_cross_quantum_abandon_grants_nothing_without_refusal() {
        // Sibling site of the tainted-END twin: a tainted image's
        // cross-quantum ABANDON (a short-lived process's exit abandon)
        // grants no resource but must NOT refuse either.
        use crate::semantics_objects::journal::tests::{
            COOKIE, EXEC, abandon_bytes, begin_bytes, function_id,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf103);
        let retained = producers(&events);
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        adapter.refuse_other_caller_image((COOKIE, EXEC));
        assert!(adapter.image_refused((COOKIE, EXEC)));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!first.resource_refused);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([abandon.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !second.resource_refused,
            "a tainted image's abandon must not void the collection"
        );
    }

    #[test]
    fn joint_resource_untainted_derived_absent_end_grants_nothing_without_refusal() {
        // I1: on an UNTAINTED image, a void-wiped neutral BEGIN's END
        // is derived-absent: collection grants no resource but must
        // NOT refuse (the journal already disposes it as
        // expected-absent). Sparing here is the absence working as
        // intended.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf110);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(!start.resource_refused);
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the wiped image stays untainted"
        );
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !terminal.resource_refused,
            "a derived-absent END must not void the collection"
        );
        assert_eq!(terminal.ordinary.len(), 1);
        assert!(terminal.ordinary[0].joint_resource.is_none());
    }

    #[test]
    fn joint_resource_untainted_unmatched_end_without_absence_refuses() {
        // I1: an unmatched END with no derived absence on an untainted
        // image still refuses (voids): sparing is the absence working
        // as intended, never a blanket excuse for unknown terminals.
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf111);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            terminal.resource_refused,
            "an unmatched END without absence must refuse"
        );
    }

    #[test]
    fn joint_resource_consumed_absent_end_duplicate_refuses() {
        // I1: derived absence is consumed on arrival. A second collect
        // of the same END after the journal consumed its excuse finds
        // no absence and refuses: duplicates still void.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf112);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_SignInit"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events.clone());
        let first = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            !first.resource_refused,
            "precondition: the absent END is spared once"
        );
        assert_eq!(
            adapter.ingest_any_from_raw(first.ordered[0], None, false),
            super::super::JournalDisposition::Contradiction(
                super::super::JournalContradiction::TerminalBeforeBegin
            )
        );
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the consumed excuse taints nothing"
        );
        drop(first);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let second = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            second.resource_refused,
            "a duplicate END after consumption must refuse"
        );
    }

    #[test]
    fn joint_resource_void_wiped_wrong_descriptor_end_refuses_collection() {
        // Collection seam: a void-wiped BEGIN releases its call, so a
        // matching late END disposes — but a descriptor-bearing END
        // for another function is independent mismatch evidence, and
        // the collection refuses it instead of disposing.
        use crate::semantics_objects::journal::tests::{
            COOKIE, ENTRY_NS, EXEC, begin_bytes, end_bytes, function_id,
        };
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(0xf1a0);
        let retained = producers(&events);
        let mut begin = begin_bytes(1, 1, function_id("C_DestroyObject"), 0);
        begin[88..96].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
        begin[126] = 1;
        let foreign = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
        let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        adapter.void_staged();
        assert!(
            !adapter.image_refused((COOKIE, EXEC)),
            "precondition: the wiped image stays untainted"
        );
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let terminal = RawJointQuantum::collect_with_adapter(
            &mut drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        assert!(
            terminal.resource_refused,
            "a wrong-descriptor END after a wipe must refuse the collection"
        );
    }
