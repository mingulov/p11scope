
    #[test]
    fn joint_resource_foreign_session_events_and_ledger_refuse_before_mutation() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xf104);
        let retained = producers(&events);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut quantum = RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4, None, &fault, &retained, |bytes| pool.reserve(bytes), &mut adapter)
        .unwrap();
        let origin = quantum.ordinary[0].joint_resource.unwrap();
        for foreign in [
            SessionDrainProducers::test_pair(NativeDomainId::mint(), events),
            SessionDrainProducers::test_pair(
                retained.native_domain(),
                EventsDomain::test_standin(0xf105),
            ),
        ] {
            let before = pool.snapshot().charged_bytes;
            let (result, allocations, _) = crate::test_alloc::count_allocs_during(|| {
                quantum.continue_collect_with_adapter(
                    &mut drain,
                    &rows,
                    1,
                    &fault,
                    &foreign,
                    &mut adapter,
                )
            });
            assert_eq!(result, Err(RawQuantumRefusal::ForeignDrain));
            assert_eq!(allocations, 0);
            assert_eq!(pool.snapshot().charged_bytes, before);
            assert_eq!(adapter.ledger.census(), 1);
        }
        let mut other = resource_adapter(&pool);
        let (result, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            other
                .ledger
                .charge_collected(retained.native_domain(), 1, 1, Some(&origin))
        });
        assert!(matches!(
            result,
            Err(super::super::LedgerRefusal::ReplayRefused)
        ));
        assert_eq!(allocations, 0);
        assert_eq!(other.ledger.census(), 0);
        assert_eq!(quantum.audit.ingested, 2);
        assert!(!quantum.h0_reported);
        assert_eq!(
            quantum.ready_for_ingest(&adapter, &retained),
            Err(RawQuantumRefusal::H0Undelivered)
        );
    }

    #[test]
    fn joint_resource_original_open_preserves_lineage_across_raw_quanta() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let events = EventsDomain::test_standin(0xf106);
        let retained = producers(&events);
        let pool = SemanticResourcePool::default();
        let mut adapter = resource_adapter(&pool);
        let fault = SteadyFault(Cell::new(None));
        let mut start_drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec()], 1),
            events.clone(),
        );
        let start = RawJointQuantum::collect_with_adapter(
            &mut start_drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let reservation = start.invocations[0].reservation;
        // Exercise resource custody only at the actual original ingest
        // helper. No H0 watermark, grant, bootstrap or seal is fabricated.
        assert_eq!(
            adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
            super::super::JournalDisposition::BeginAdmitted
        );
        drop(start);
        adapter.ledger.release_raw(&reservation);
        assert_eq!(adapter.ledger.census(), 1);
        let mut end_drain =
            EventDrain::over_domain(ScriptedRecords::records([end.to_vec()], 1), events);
        let end = RawJointQuantum::collect_with_adapter(
            &mut end_drain,
            &rows,
            4,
            &fault,
            &retained,
            |bytes| pool.reserve(bytes),
            &mut adapter,
        )
        .unwrap();
        let origin = end.ordinary[0]
            .joint_resource
            .as_ref()
            .expect("retained original BEGIN");
        assert!(origin.matches_producers(&retained));
        assert!(!end.resource_refused);
        adapter
            .ledger
            .charge_collected(retained.native_domain(), 1, 10, Some(origin))
            .unwrap();
        assert_eq!(adapter.ledger.census(), 1);
        assert_eq!(adapter.ledger.staged(), 1);
    }

    #[test]
    fn joint_resource_retained_return_accepts_abandon_but_not_end() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, abandon_bytes, begin_bytes, end_bytes_absent, function_id, ordinary_for,
        };
        use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
        // Run the never-both negative first: the repair must not authorize
        // native END after an already corroborated ordinary return.
        for abandon in [false, true] {
            let rows = publish_object_descriptors();
            let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
            let ordinary = ordinary_for(&begin, 0);
            let events = EventsDomain::test_standin(0xf107);
            let retained = producers(&events);
            let pool = SemanticResourcePool::default();
            let mut adapter = resource_adapter(&pool);
            let fault = SteadyFault(Cell::new(None));
            let pending = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::from([
                begin.to_vec(),
                crate::events::event_bytes(&ordinary).to_vec(),
            ])));
            let mut drain = EventDrain::over_domain(ArrivingRecords::new(&pending), events);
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
            // Actual decoded originals enter the existing resource seam;
            // this lower-level test mints no H0 admission, H3 or seal.
            assert_eq!(
                adapter.ingest_any_from_raw(start.ordered[0], Some(reservation), false),
                super::super::JournalDisposition::BeginAdmitted
            );
            assert_eq!(
                adapter.ingest_any_from_raw(start.ordered[1], None, false),
                super::super::JournalDisposition::ReturnObserved
            );
            drop(start);
            adapter.ledger.release_raw(&reservation);
            let before = adapter.ledger.roles_for_test();
            let original = adapter.staged.open[&(1, 1)].begin;
            assert_eq!(before[..4], [0, 1, 0, 0]);
            let terminal = if abandon {
                let mut bytes = abandon_bytes(
                    1,
                    1,
                    JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
                    (ordinary.image.task_cookie, ordinary.image.exec_id),
                );
                bytes[48..52].copy_from_slice(&begin[104..108]);
                bytes.to_vec()
            } else {
                end_bytes_absent(&begin, 0, ENTRY_NS + 100).to_vec()
            };
            pending.borrow_mut().push_back(terminal);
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
            assert!(terminal.matches_producers(&retained));
            assert_eq!(adapter.ledger.roles_for_test(), before, "no new membership");
            assert_eq!(adapter.staged.open[&(1, 1)].begin.bytes(), original.bytes());
            assert_eq!(
                terminal.resource_refused, !abandon,
                "only the genuine retained ABANDON continuation preserves resource custody"
            );
            if abandon {
                assert_eq!(terminal.invocations.len(), 1);
                assert!(!terminal.invocations[0].owns_raw);
                assert!(
                    adapter
                        .ledger
                        .matches_reservation(&terminal.invocations[0].reservation)
                );
                assert_eq!(
                    adapter.ingest_any_from_raw(terminal.ordered[0], None, false),
                    super::super::JournalDisposition::AbandonStaged
                );
                assert_eq!(adapter.staged.open[&(1, 1)].begin.bytes(), original.bytes());
                assert_eq!(adapter.ledger.roles_for_test(), before);
            } else {
                assert!(terminal.invocations.is_empty());
                assert!(terminal.ordinary[0].joint_resource.is_none());
                assert_eq!(
                    adapter.ingest_any_from_raw(terminal.ordered[0], None, false),
                    super::super::JournalDisposition::Contradiction(
                        super::super::JournalContradiction::CallAndEnd
                    )
                );
                assert!(
                    adapter.staged.open.is_empty(),
                    "the existing contradiction taints/removes its invalid START"
                );
                assert_eq!(adapter.ledger.roles_for_test()[..4], [0, 0, 0, 0]);
            }
        }
    }

    #[test]
    fn joint_native_first_begin_idle_then_end_keeps_one_reserved_quantum() {
        use crate::semantics_objects::journal::tests::{
            ENTRY_NS, begin_bytes, end_bytes_absent, function_id,
        };
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
        let queue = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::from([
            begin.to_vec()
        ])));
        let events = EventsDomain::test_standin(38);
        let retained = producers(&events);
        let mut adapter = resource_adapter(&SemanticResourcePool::default());
        let mut drain = EventDrain::over_domain(ArrivingRecords::new(&queue), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            }, &mut adapter)
            .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(quantum.ordered.len(), 1);
        assert_eq!(quantum.pending_h0_records(), 0);
        for _ in 0..16 {
            let idle = quantum
                .continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter)
                .unwrap();
            assert_eq!(idle.attempted, 0);
            assert_eq!(quantum.ordered.len(), 1);
            assert_eq!(pool.snapshot().charged_bytes, charged);
        }
        // No provider timer exists in this collector. Empty ticks do not
        // manufacture an END, expiry or new raw reservation.
        queue.borrow_mut().push_back(end.to_vec());
        let returned = quantum
            .continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter)
            .unwrap();
        assert_eq!(returned.attempted, 1);
        assert_eq!(quantum.ordered.len(), 2);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(quantum.pending_h0_records(), 1);
        assert_eq!(
            quantum.ordinary[0].base.event.event_type,
            p11scope_ebpf_common::event_type::CALL
        );
        assert_eq!(quantum.audit.ingested, 2);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_1024_owners_do_not_fill_4096_custody_at_work_boundary() {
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
        let events = EventsDomain::test_standin(39);
        let retained = producers(&events);
        let mut adapter = resource_adapter(&SemanticResourcePool::default());
        let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 2_048), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            }, &mut adapter)
            .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(quantum.ordered.len(), 1_024);
        assert_eq!(quantum.pending_h0_records(), 0);
        assert_eq!(drain.source().remaining(), 1_024);
        let poll = quantum
            .continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter)
            .unwrap();
        assert_eq!(poll.attempted, 1_024);
        assert_eq!(quantum.ordered.len(), 2_048);
        assert_eq!(quantum.pending_h0_records(), 1_024);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            (1_024..2_048).collect::<Vec<_>>()
        );
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(quantum.audit.ingested, 2_048);
        assert_eq!(quantum.audit.ordinary, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_malformed_attempts_exhaust_capacity_without_extra_poll() {
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(40);
        let retained = producers(&events);
        let mut adapter = resource_adapter(&SemanticResourcePool::default());
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(vec![vec![0xff; 3]; 1_027], 1_025),
            events,
        );
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 1_025, None, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            }, &mut adapter)
            .unwrap();
        assert_eq!(quantum.audit.malformed_delta, 1_024);
        assert_eq!(quantum.ordered.len(), 0);
        let poll = quantum
            .continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter)
            .unwrap();
        assert_eq!(poll.attempted, 1);
        assert_eq!(drain.source().remaining(), 2);
        assert_eq!(quantum.audit.malformed_delta, 1_025);
        assert_eq!(quantum.pending_h0_records(), 0);
        assert!(matches!(
            quantum.continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter),
            Err(RawQuantumRefusal::Capacity)
        ));
        assert_eq!(drain.source().remaining(), 2);
    }

    #[test]
    fn joint_native_first_later_healthy_read_cannot_erase_interpoll_failure() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let rows = publish_object_descriptors();
        let events = EventsDomain::test_standin(41);
        let retained = producers(&events);
        let mut adapter = resource_adapter(&SemanticResourcePool::default());
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([begin.to_vec()], 1), events);
        let pool = SemanticResourcePool::default();
        let fault = SteadyFault(Cell::new(None));
        let mut quantum =
            RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            }, &mut adapter)
            .unwrap();
        let original = (quantum.audit.fault_before, quantum.audit.fault_after);
        let charged = pool.snapshot().charged_bytes;
        fault.0.set(Some(FaultReadError::Unreadable));
        assert!(matches!(
            quantum.continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter),
            Err(RawQuantumRefusal::Fault(FaultReadError::Unreadable))
        ));
        fault.0.set(None);
        assert_eq!(
            quantum
                .continue_collect_with_adapter(&mut drain, &rows, 1_024, &fault, &retained, &mut adapter)
                .unwrap()
                .attempted,
            0
        );
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            original
        );
        let (records, failed) = quantum
            .take_h0_input(retained.native_domain(), 1_024)
            .unwrap();
        assert!(records.is_empty());
        assert!(
            failed,
            "lost interpolation evidence stays failed after later healthy reads"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }

    #[test]
    fn joint_native_first_foreign_continuation_is_nonconsuming() {
        use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
        let rows = publish_object_descriptors();
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let events = EventsDomain::test_standin(42);
        let retained = producers(&events);
        let mut adapter = resource_adapter(&SemanticResourcePool::default());
        let queue = std::rc::Rc::new(RefCell::new(std::collections::VecDeque::new()));
        let mut drain = EventDrain::over_domain(ArrivingRecords::new(&queue), events.clone());
        let fault = SteadyFault(Cell::new(None));
        let pool = SemanticResourcePool::default();
        let mut quantum =
            RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4, None, &fault, &retained, |bytes| {
                pool.reserve(bytes)
            }, &mut adapter)
            .unwrap();
        queue.borrow_mut().push_back(begin.to_vec());
        let stranger = producers(&events);
        assert_eq!(
            quantum.continue_collect_with_adapter(&mut drain, &rows, 1, &fault, &stranger, &mut adapter),
            Err(RawQuantumRefusal::ForeignDrain)
        );
        let mut changed_rows = rows;
        changed_rows[0].guard ^= 1;
        assert_eq!(
            quantum.continue_collect_with_adapter(&mut drain, &changed_rows, 1, &fault, &retained, &mut adapter),
            Err(RawQuantumRefusal::ForeignDescriptors)
        );
        let foreign_events = EventsDomain::test_standin(43);
        let mut foreign_drain =
            EventDrain::over_domain(ArrivingRecords::new(&queue), foreign_events);
        assert_eq!(
            quantum.continue_collect_with_adapter(&mut foreign_drain, &rows, 1, &fault, &retained, &mut adapter),
            Err(RawQuantumRefusal::ForeignDrain)
        );
        for work in [0, 1_025] {
            assert_eq!(
                quantum.continue_collect_with_adapter(&mut drain, &rows, work, &fault, &retained, &mut adapter),
                Err(RawQuantumRefusal::InvalidLimit)
            );
        }
        assert_eq!(queue.borrow().len(), 1);
        assert_eq!(quantum.attempted, 0);
        assert_eq!(
            quantum
                .continue_collect_with_adapter(&mut drain, &rows, 1, &fault, &retained, &mut adapter)
                .unwrap()
                .attempted,
            1
        );
        assert_eq!(quantum.ordered.len(), 1);
        assert!(queue.borrow().is_empty());
    }

    #[test]
    fn joint_native_first_changed_and_saturated_faults_stay_failed() {
        struct MutableFault(Cell<u64>);
        impl FaultEpoch for MutableFault {
            fn fault_epoch(&self) -> Result<u64, FaultReadError> {
                Ok(self.0.get())
            }
        }
        for saturated in [false, true] {
            let rows = publish_object_descriptors();
            let events = EventsDomain::test_standin(44);
            let retained = producers(&events);
            let mut adapter = resource_adapter(&SemanticResourcePool::default());
            let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
            let fault = MutableFault(Cell::new(7));
            let pool = SemanticResourcePool::default();
            let mut quantum =
                RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4, None, &fault, &retained, |bytes| {
                    pool.reserve(bytes)
                }, &mut adapter)
                .unwrap();
            fault.0.set(if saturated { u64::MAX } else { 8 });
            let changed = quantum.continue_collect_with_adapter(&mut drain, &rows, 1, &fault, &retained, &mut adapter);
            if saturated {
                assert_eq!(
                    changed,
                    Err(RawQuantumRefusal::Fault(FaultReadError::Saturated))
                );
            } else {
                assert_eq!(changed.unwrap().attempted, 0);
                assert_eq!(quantum.audit.fault_after, 8);
            }
            fault.0.set(7);
            assert_eq!(
                quantum
                    .continue_collect_with_adapter(&mut drain, &rows, 1, &fault, &retained, &mut adapter)
                    .unwrap()
                    .attempted,
                0
            );
            assert!(quantum.collection_failed());
            assert_eq!(quantum.audit.fault_before, 7);
            if saturated {
                assert_eq!(quantum.audit.fault_error, Some(FaultReadError::Saturated));
            }
        }
    }

    #[test]
    fn joint_native_first_counter_regression_saturation_and_discard_only_are_explicit() {
        struct CounterSource(std::rc::Rc<Cell<u64>>);
        impl RecordSource for CounterSource {
            fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
                None::<Vec<u8>>
            }
            fn discarded(&self) -> u64 {
                self.0.get()
            }
        }
        for (initial, later, expected_error, delta) in [
            (2, 2, false, 0),
            (2, 3, false, 1),
            (2, 1, true, 0),
            (u64::MAX, u64::MAX, true, 0),
            (0, u64::MAX, true, u64::MAX),
        ] {
            let rows = publish_object_descriptors();
            let events = EventsDomain::test_standin(45);
            let retained = producers(&events);
            let counter = std::rc::Rc::new(Cell::new(initial));
            let mut drain = EventDrain::over_domain(CounterSource(counter.clone()), events);
            let fault = SteadyFault(Cell::new(None));
            let pool = SemanticResourcePool::default();
            let mut quantum =
                RawJointQuantum::collect(&mut drain, &rows, 4, &fault, &retained, |bytes| {
                    pool.reserve(bytes)
                })
                .unwrap();
            counter.set(later);
            assert_eq!(
                quantum
                    .continue_collect(&mut drain, &rows, 1, &fault)
                    .unwrap()
                    .attempted,
                0
            );
            assert_eq!(
                quantum.audit.malformed_delta, 0,
                "an unprovable counter is not an invented malformed record"
            );
            assert_eq!(quantum.audit.discarded_delta, delta);
            assert_eq!(quantum.audit.counter_error, expected_error);
            let mut finalizer = crate::semantics_objects::journal::ScriptedH3Source::once(
                crate::semantics_objects::journal::H3DispositionEvidence::scripted_clean(1),
            );
            let receipt = crate::semantics_objects::journal::JournalAuditReceipt::collect(
                &quantum.audit,
                &mut finalizer,
                1,
            );
            let checked = receipt.check(None, 0, 1, &Ok(7));
            assert_eq!(
                checked,
                if expected_error {
                    Err(crate::semantics_objects::journal::JournalGap::CounterUnprovable)
                } else if delta != 0 {
                    Err(crate::semantics_objects::journal::JournalGap::Discarded)
                } else {
                    Ok(())
                }
            );
            counter.set(2);
            quantum
                .continue_collect(&mut drain, &rows, 1, &fault)
                .unwrap();
            assert_eq!(quantum.audit.counter_error, expected_error || later > 2);
            assert_eq!(quantum.audit.malformed_delta, 0);
        }
    }

    #[test]
    fn joint_raw_quantum_retains_original_dispatch_order_and_h0_records() {
        use crate::semantics_objects::journal::tests::{
            begin_bytes, end_bytes_absent, function_id, ordinary_for,
        };
        let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
        let mut ordinary = ordinary_for(&begin, 0);
        let end = end_bytes_absent(&begin, 0, ordinary.ts_ns);
        ordinary.event_type = p11scope_ebpf_common::event_type::FORK;
        let events = EventsDomain::test_standin(33);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(
                [
                    begin.to_vec(),
                    crate::events::event_bytes(&ordinary),
                    end.to_vec(),
                ],
                3,
            ),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let before = pool.snapshot().charged_bytes;
        let fault = FaultProbe(Cell::new(11));
        let quantum = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            3,
            &fault,
            &producers(&events),
            |bytes| pool.reserve(bytes),
        )
        .unwrap_or_else(|reason| panic!("original quantum must be retained: {reason:?}"));
        assert!(matches!(quantum.ordered[0], JournalIngestItem::Journal(_)));
        assert!(matches!(quantum.ordered[1], JournalIngestItem::Ordinary(_)));
        assert!(matches!(quantum.ordered[2], JournalIngestItem::Journal(_)));
        assert_eq!(quantum.ordinary.len(), 2);
        assert_eq!(
            quantum
                .h0_origins
                .iter()
                .map(|origin| origin.wire_index)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(
            quantum.ordinary[0].base.event.event_type,
            p11scope_ebpf_common::event_type::FORK
        );
        assert_eq!(
            quantum.ordinary[1].base.event.event_type,
            p11scope_ebpf_common::event_type::CALL
        );
        assert_eq!(quantum.ordinary[0].base.event.ts_ns, ordinary.ts_ns);
        assert_eq!(quantum.ordinary[0].base.event.pid_tgid, ordinary.pid_tgid);
        assert_eq!(quantum.audit.ingested, 2);
        assert_eq!(quantum.audit.ordinary, 1);
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            (11, 12)
        );
        assert_eq!(quantum.audit.drain_domain, events.id());
        assert_eq!(quantum.audit.malformed_delta, 0);
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(
            pool.snapshot().charged_bytes,
            before + RawJointQuantum::storage_bytes(3)
        );
        drop(quantum);
        assert_eq!(pool.snapshot().charged_bytes, before);
    }

    #[test]
    fn joint_raw_quantum_shared_pool_refuses_before_poll_and_holds_exact_bound() {
        let bytes = RawJointQuantum::storage_bytes(1);
        for spare in [bytes - 1, bytes] {
            let pool = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH + spare);
            let events = EventsDomain::test_standin(34);
            let mut drain = EventDrain::over_domain(
                ScriptedRecords::events([Event::default(), Event::default()], 1),
                events.clone(),
            );
            let fault = FaultProbe(Cell::new(20));
            let outcome = RawJointQuantum::collect(
                &mut drain,
                &publish_object_descriptors(),
                1,
                &fault,
                &producers(&events),
                |requested| pool.reserve(requested),
            );
            if spare < bytes {
                assert!(matches!(outcome, Err(RawQuantumRefusal::Resource(_))));
                assert_eq!(drain.source().remaining(), 2);
                assert_eq!(fault.0.get(), 20, "refusal precedes even fault I/O");
            } else {
                let quantum = outcome.unwrap_or_else(|reason| panic!("N must fit: {reason:?}"));
                assert_eq!(quantum.ordinary.len(), 1);
                assert_eq!(drain.source().remaining(), 1);
                assert_eq!(
                    pool.snapshot().charged_bytes,
                    SEMANTIC_TRANSITION_SCRATCH + bytes
                );
                drop(quantum);
                assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
            }
        }
    }

    #[test]
    fn joint_raw_quantum_foreign_drain_refuses_without_reserve_or_poll() {
        let actual = EventsDomain::test_standin(35);
        let foreign = EventsDomain::test_standin(36);
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::events([Event::default()], 1), actual);
        let fault = FaultProbe(Cell::new(30));
        let outcome = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            1,
            &fault,
            &producers(&foreign),
            |_| panic!("foreign raw custody cannot reserve"),
        );
        assert!(matches!(outcome, Err(RawQuantumRefusal::ForeignDrain)));
        assert_eq!(fault.0.get(), 30);
        assert_eq!(drain.source().remaining(), 1);
    }

    #[test]
    fn joint_raw_quantum_keeps_original_malformed_audit_without_repoll() {
        let events = EventsDomain::test_standin(37);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records(
                [vec![0xff; 3], crate::events::event_bytes(&Event::default())],
                2,
            ),
            events.clone(),
        );
        let pool = SemanticResourcePool::default();
        let fault = FaultProbe(Cell::new(40));
        let quantum = RawJointQuantum::collect(
            &mut drain,
            &publish_object_descriptors(),
            2,
            &fault,
            &producers(&events),
            |bytes| pool.reserve(bytes),
        )
        .unwrap_or_else(|reason| {
            panic!("malformed prefix still retains consumed truth: {reason:?}")
        });
        assert_eq!(quantum.ordinary.len(), 1);
        assert_eq!(quantum.audit.malformed_delta, 1);
        assert_eq!(
            (quantum.audit.fault_before, quantum.audit.fault_after),
            (40, 41)
        );
        assert_eq!(drain.source().remaining(), 0);
        assert_eq!(drain.malformed(), 1);
    }

    /// The owner's disjoint split lends the adapter and the model at
    /// once: the H9 delivery shape (a model call against the adapter's
    /// mutable ledger) compiles and accounts through the one ledger.
    /// Separate whole-owner borrows cannot express this pair.
    #[test]
    fn joint_capture_owner_parts_lends_disjoint_adapter_and_model() {
        use crate::kinds::function_id;
        use crate::semantics_objects::{
            CallKey, HandleInput, LostOutcome, MechanismEvidence, ObjectDomain, OriginFact,
            OutputEvidence, RefCut, SlotScope,
        };

        let pool = SemanticResourcePool::default();
        let mut owner = JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            pool.reserver(),
        );
        let (adapter, model) = owner.parts();
        let domain = ObjectDomain::reference(11, 12, 13, 14, 1);
        model
            .register_domain(domain)
            .expect("reference domain registers");
        let origin = OriginFact {
            domain,
            cut: RefCut::reference(1),
            key: CallKey::reference(1),
            entry_ns: 100,
            function: function_id("C_CreateObject").expect("known function"),
            session: HandleInput::Absent,
            inputs: [HandleInput::Absent, HandleInput::Absent],
            requested: [None, None],
            entry_mechanism: MechanismEvidence::NotCaptured,
            scope: SlotScope::Unknown,
            entry_output: OutputEvidence::NotCaptured,
            thread: 1,
        };
        let token = model
            .begin(origin, adapter.ledger_mut())
            .expect("begin admits against the owner's ledger");
        assert_eq!(
            adapter.ledger().census(),
            1,
            "the model charge lands in the owner's ledger"
        );
        assert!(
            adapter.ledger().charged_bytes() > 0,
            "admitted model storage is accounted"
        );
        // The lost-outcome bound releases the same pending call through
        // the same split borrow; the model and ledger stay consistent.
        let _ = model.outcome_lost(
            LostOutcome::Ticket(token, RefCut::reference(2)),
            adapter.ledger_mut(),
        );
        assert_eq!(adapter.ledger().census(), 0);
        assert_eq!(adapter.ledger().charged_bytes(), 0);
    }

    /// A populated owner's teardown keeps storage accounted until the
    /// storage itself is released, then refunds the pool exactly once.
    /// Field order (model before adapter) keeps the ledger alive across
    /// model teardown; the drop below pins the full refund.
    #[test]
    fn joint_capture_owner_populated_drop_refunds_pool_exactly_once() {
        use crate::kinds::function_id;
        use crate::semantics_objects::{
            CallKey, HandleInput, MechanismEvidence, ObjectDomain, OriginFact, OutputEvidence,
            RefCut, SlotScope,
        };

        let pool = SemanticResourcePool::default();
        let baseline = pool.snapshot().charged_bytes;
        let mut owner = JointCaptureOwner::new(
            crate::semantics_objects::journal::JournalLimits::policy(),
            pool.reserver(),
        );
        {
            let (adapter, model) = owner.parts();
            let domain = ObjectDomain::reference(21, 22, 23, 24, 1);
            model
                .register_domain(domain)
                .expect("reference domain registers");
            let origin = OriginFact {
                domain,
                cut: RefCut::reference(1),
                key: CallKey::reference(1),
                entry_ns: 100,
                function: function_id("C_CreateObject").expect("known function"),
                session: HandleInput::Absent,
                inputs: [HandleInput::Absent, HandleInput::Absent],
                requested: [None, None],
                entry_mechanism: MechanismEvidence::NotCaptured,
                scope: SlotScope::Unknown,
                entry_output: OutputEvidence::NotCaptured,
                thread: 1,
            };
            model
                .begin(origin, adapter.ledger_mut())
                .expect("begin admits against the owner's ledger");
        }
        assert_eq!(
            owner.ledger().census(),
            1,
            "live model storage stays accounted before teardown"
        );
        assert!(
            owner.ledger().charged_bytes() > 0,
            "live model bytes stay charged before teardown"
        );
        assert!(
            pool.snapshot().charged_bytes > baseline,
            "the pool holds the owner's charges while it lives"
        );
        drop(owner);
        assert_eq!(
            pool.snapshot().charged_bytes,
            baseline,
            "teardown refunds every owner charge exactly once"
        );
    }
