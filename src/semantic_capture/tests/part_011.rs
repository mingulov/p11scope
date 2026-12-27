
/// H7 slice D activation: mixed ordinary/lifecycle/object records flow
/// through the session's single retained cursor; a delayed object CALL
/// keeps its exact validated payload and original position once; a
/// no-call tick resolves it; malformed suffix and partial/extra-length
/// twins disclose loss without positive object facts; bare Event
/// consumers are unchanged; stop drains without duplicating the call.
#[test]
fn object_producer_full_record_mixed_cursor_and_pending() {
    use crate::discovery::caller_registry::instance_input::CallEvidence;
    use crate::events::{
        EventDrain, ScriptedRecords, decode, poll_object_records_to_position, record_bytes,
    };
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_LAYOUT_LP64, ObjectAttributeListWire, ObjectAttributeWire,
        ObjectCallWire, publish_object_descriptors,
    };

    let descriptors = publish_object_descriptors();
    let function = crate::kinds::function_id("C_CreateObject").expect("Create ordinal");
    assert_eq!(function, 20);
    let index = function + 1;
    assert_eq!(descriptors[index as usize].action, OBJECT_ACTION_CREATE);

    // One exact validated Create tail: observed result handle plus a
    // classified request cell, an inspected request list and empty
    // remainder.
    let tail = ObjectCallWire {
        version: 1,
        bytes: 240,
        descriptor_index: index,
        flags: 0,
        layout: OBJECT_LAYOUT_LP64,
        action: OBJECT_ACTION_CREATE,
        entry_derive: 0,
        reserved0: 0,
        input_handles: [0, 0],
        result_handles: [0xA11CE, 0],
        find_handles: [0; 8],
        input_status: [0, 0],
        result_status: [1, 0],
        find_status: [0; 8],
        find_len: 0,
        find_flags: 0,
        find_valid: 0,
        reserved1: 0,
        requested: [
            ObjectAttributeListWire {
                cells: [
                    ObjectAttributeWire {
                        kind: 1,
                        status: 1,
                        value: 3,
                    },
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                    ObjectAttributeWire::default(),
                ],
                inspected: 1,
                flags: 1,
                reserved: 0,
            },
            ObjectAttributeListWire::default(),
        ],
        result_attributes: ObjectAttributeListWire::default(),
        reserved2: 0,
    };
    assert_eq!(std::mem::size_of::<ObjectCallWire>(), 240);
    let tail_bytes: [u8; 240] = unsafe { std::mem::transmute(tail) };
    assert!(
        p11scope_ebpf_common::object_wire::validate_object_tail(
            &tail_bytes,
            &descriptors[index as usize]
        ),
        "the scripted tail must validate against its frozen row"
    );

    // Base records reuse the exact routing fixtures; the lifecycle
    // record differs only in its non-CALL type.
    let domain = NativeDomainId::mint();
    let mut io = ScriptIo::new(domain);
    let mut capture = capture(&io);
    io.call(1, 0);
    io.call(1, 0);
    io.call(1, 0);
    let ordinary = io.records.pop_front().expect("ordinary base").base;
    let object_base = io.records.pop_front().expect("object base").base;
    let mut lifecycle = io.records.pop_front().expect("lifecycle base").base;
    lifecycle.event.event_type = p11scope_ebpf_common::event_type::FORK;

    // The single cursor delivers alternating 368/608-byte records in
    // order with no second drain: ordinary, lifecycle, object.
    let mut object_record = record_bytes(&object_base);
    object_record.extend_from_slice(&tail_bytes);
    assert_eq!(object_record.len(), 368 + 240);
    let script = vec![
        record_bytes(&ordinary),
        record_bytes(&lifecycle),
        object_record,
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(script, 3));
    let mut decoded = Vec::new();
    assert!(
        !drain.poll_object_records(None, &descriptors, |record| {
            decoded.push(record);
            ControlFlow::Continue(())
        }),
        "the scripted source ends after its three records"
    );
    assert_eq!(decoded.len(), 3);
    assert!(decoded[0].object.is_none());
    assert!(decoded[1].object.is_none());
    let carried = decoded[2].object.as_ref().expect("validated object tail");
    assert_eq!(carried.tail_bytes(), &tail_bytes);
    assert_eq!(carried.descriptor_index(), index);
    assert_eq!(drain.malformed(), 0);

    // Malformed suffix (valid prefix, corrupt tail) and
    // partial/extra-length twins disclose loss; nothing decodes.
    let mut bad_suffix = record_bytes(&object_base);
    let mut bad_tail = tail_bytes;
    bad_tail[0] = 2;
    bad_suffix.extend_from_slice(&bad_tail);
    let mut twins = vec![
        bad_suffix,
        vec![9u8; 367],
        vec![9u8; 369],
        vec![9u8; 607],
        vec![9u8; 609],
    ];
    // A truncated valid object record is partial, not a prefix decode.
    twins.push(record_bytes(&object_base)[..367].to_vec());
    let mut spoiled = EventDrain::over(ScriptedRecords::records(twins, 6));
    let mut spoiled_count = 0;
    assert!(
        !spoiled.poll_object_records(None, &descriptors, |_| {
            spoiled_count += 1;
            ControlFlow::Continue(())
        }),
        "the spoiled script ends"
    );
    assert_eq!(spoiled_count, 0);
    assert_eq!(spoiled.malformed(), 6);

    // Bare Event consumers are unchanged: 368 decodes, every other
    // selected form refuses without a tail read.
    assert!(decode(&record_bytes(&ordinary)).is_some());
    let mut full = record_bytes(&object_base);
    full.extend_from_slice(&tail_bytes);
    assert!(decode(&full).is_none());
    assert!(decode(&vec![9u8; 607]).is_none());
    assert!(decode(&vec![9u8; 609]).is_none());

    // The delayed object CALL: a failing scan parks it in Pending
    // with its payload; the no-call tick resolves it exactly once
    // with its original collection position.
    io.records.extend(decoded);
    io.fail_file = Some(0);
    let parked = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        parked.calls().count(),
        0,
        "failing scans park both calls in Pending"
    );
    assert!(
        parked
            .outcomes()
            .iter()
            .any(|item| matches!(item, TickOutcome::Other(_))),
        "the lifecycle record still reports while calls wait"
    );
    assert_eq!(capture.work.awaiting.len(), 2);
    io.fail_file = None;
    let resolved = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = resolved.calls().collect();
    assert_eq!(joined.len(), 2, "both parked calls resolve once");
    let object = joined
        .iter()
        .find(|call| call.record().event.event_type == event_type::CALL && call.token() == Some(3))
        .expect("the object CALL resolves at its original position");
    assert_eq!(object.token(), Some(3));
    // A quiet tick emits nothing further: no duplicate delivery.
    let quiet = capture.tick_with(&mut io).unwrap();
    assert_eq!(quiet.calls().count(), 0);
    assert!(capture.work.awaiting.is_empty());

    // The owned H3 routed call converts move-only with its exact
    // validated payload; the position is the original cursor order.
    let owned: Vec<_> = resolved.into_outcomes().into_iter().collect();
    let mut evidence = None;
    for outcome in owned {
        if let TickOutcome::Call(call) = outcome
            && call.token() == Some(3)
        {
            evidence = CallEvidence::from_routed(call);
        }
    }
    let evidence = evidence.expect("object CALL converts to evidence");
    assert_eq!(evidence.token(), 3);
    assert_eq!(
        evidence
            .object_tail()
            .expect("evidence carries the tail")
            .tail_bytes(),
        &tail_bytes
    );

    // A malformed collection discloses loss and forbids positives.
    io.collection_status = CollectionStatus::Malformed;
    io.call(1, 0);
    let failed = capture.tick_with(&mut io).unwrap();
    assert!(
        failed
            .calls()
            .all(|call| !matches!(call.route(), Route::Joined(_))),
        "malformed collection forbids positive routes"
    );

    // Stop drains once: Stopped is disclosed, nothing is duplicated.
    let stopped = capture.stop();
    assert!(
        stopped.outcomes().iter().any(|item| matches!(
            item,
            TickOutcome::Invalidation(value)
                if matches!(value.scope(), InvalidationScope::Stopped)
        )),
        "stop discloses Stopped"
    );
    assert!(capture.work.awaiting.is_empty());

    // The stop-time bounded cursor delivers the 608-byte form intact.
    let mut terminal = EventDrain::over(ScriptedRecords::records([full], 1));
    let mut terminal_decoded = Vec::new();
    // The Q stop stands after the one record (8 scripted bytes).
    let (post_q, backlog) =
        poll_object_records_to_position(&mut terminal, 8, None, &descriptors, |record| {
            terminal_decoded.push(record);
            ControlFlow::Continue(())
        })
        .expect("bounded stop drain");
    assert!(!post_q && !backlog);
    assert_eq!(terminal_decoded.len(), 1);
    assert_eq!(
        terminal_decoded[0]
            .object
            .as_ref()
            .expect("stop drain keeps the tail")
            .tail_bytes(),
        &tail_bytes
    );
}
fn stash_watched() -> RetainedInventoryTarget {
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    pins.retain_inventory_target(PinnedObjectId(0)).unwrap()
}
fn merge_receipt(
    domain: NativeDomainId,
    cookie: u64,
    watched: &RetainedInventoryTarget,
) -> CurrentPartitionReceipt {
    CurrentPartitionReceipt::scripted(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        Arc::new(PidPin::test_proc_only(4321)),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched.share(),
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        Vec::new(),
    )
}
#[test]
fn merge_stashed_current_appends_fresh_first() {
    let domain = NativeDomainId::mint();
    let watched = stash_watched();
    let mut report = TickReport::scripted(
        Vec::new(),
        vec![
            merge_receipt(domain, 1, &watched),
            merge_receipt(domain, 2, &watched),
        ],
    );
    let stashed = vec![
        merge_receipt(domain, 3, &watched),
        merge_receipt(domain, 4, &watched),
    ];
    assert_eq!(report.merge_stashed_current(stashed), 0);
    let cookies: Vec<u64> = report
        .current()
        .iter()
        .map(|receipt| receipt.image().task_cookie)
        .collect();
    assert_eq!(
        cookies,
        vec![1, 2, 3, 4],
        "fresh receipts first, stashed appended"
    );
}
#[test]
fn merge_stashed_current_truncates_to_batch_capacity() {
    let domain = NativeDomainId::mint();
    let watched = stash_watched();
    let mut report = TickReport::scripted(Vec::new(), vec![merge_receipt(domain, 0, &watched)]);
    let stashed: Vec<_> = (1..=MAX_INSTANCES as u64)
        .map(|cookie| merge_receipt(domain, cookie, &watched))
        .collect();
    assert_eq!(report.merge_stashed_current(stashed), 1);
    assert_eq!(report.current().len(), MAX_INSTANCES);
    assert_eq!(
        report.current()[0].image().task_cookie,
        0,
        "the fresh receipt survives truncation"
    );
}
#[test]
fn merge_stashed_outcomes_sheds_calls_before_invalidations() {
    let domain = NativeDomainId::mint();
    let call = || {
        let stamp = InstanceStamp::default();
        TickOutcome::Call(RoutedCall::scripted(
            domain,
            DecodedEventRecord {
                joint_resource: None,
                base: event_record_with_routing(
                    p11scope_ebpf_common::Event::default(),
                    stamp,
                    0x2200,
                ),
                object: None,
            },
            Route::Unknown(UnknownReason::PendingCapacity),
            None,
            Some(1),
        ))
    };
    let invalidation = TickOutcome::Invalidation(Invalidation {
        domain,
        scope: InvalidationScope::FaultEra,
        position: Some(1025),
    });
    assert!(invalidation.is_invalidation());
    assert!(!call().is_invalidation());
    let mut report = TickReport::scripted((0..MAX_INSTANCES).map(|_| call()).collect(), Vec::new());
    assert_eq!(report.merge_stashed_outcomes(vec![invalidation]), 1);
    assert_eq!(report.outcomes().len(), MAX_INSTANCES);
    assert!(
        report
            .outcomes()
            .iter()
            .any(|outcome| matches!(outcome, TickOutcome::Invalidation(_))),
        "the merged invalidation survives a full batch: a call sheds instead"
    );
}

#[test]
fn dropped_batch_shed_counts_unjoined_calls_by_route() {
    // A dropped batch sheds its unjoined calls by route: Unknown under
    // their reason label, Pending under `pending`. Joined calls are
    // already counted in joined and must not shed; invalidations carry
    // no calls.
    let domain = NativeDomainId::mint();
    let call = |route, token| {
        let stamp = InstanceStamp::default();
        TickOutcome::Call(RoutedCall::scripted(
            domain,
            DecodedEventRecord {
                joint_resource: None,
                base: event_record_with_routing(
                    p11scope_ebpf_common::Event::default(),
                    stamp,
                    0x2200,
                ),
                object: None,
            },
            route,
            None,
            Some(token),
        ))
    };
    let outcomes = vec![
        call(Route::Joined(InstanceId::from_raw(1)), 1),
        call(Route::Joined(InstanceId::from_raw(1)), 2),
        call(Route::Unknown(UnknownReason::Unobserved), 3),
        call(Route::Unknown(UnknownReason::Unobserved), 4),
        call(Route::Unknown(UnknownReason::Evicted), 5),
        call(Route::Pending, 6),
        TickOutcome::Invalidation(Invalidation {
            domain,
            scope: InvalidationScope::FaultEra,
            position: Some(1025),
        }),
    ];
    assert_eq!(
        unjoined_shed_counts(&outcomes),
        BTreeMap::from([("evicted", 1), ("pending", 1), ("unobserved", 2),]),
        "joined calls and invalidations shed nothing"
    );
    assert!(
        unjoined_shed_counts(&[]).is_empty(),
        "an empty drop sheds nothing"
    );
}

#[test]
fn tick_report_carries_disposition_inputs() {
    // C5: each tick stamps its allocation watermark and
    // route-waiting floor for the finalizer's disposition evidence.
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert_eq!(report.allocated_below(), capture.positions.next_token);
    assert!(capture.positions.next_token > 1);
    assert_eq!(report.awaiting_floor(), None);
    assert_eq!(report.shed_floor(), None);
    assert!(!report.exhausted());
    // A scan-waiting call holds its allocated position in
    // awaiting: the floor names it while the watermark advances
    // past it.
    capture.limits.scans = 1;
    io.fail_file = Some(1);
    io.semantic_call("C_SignInit", 1, 0);
    let pending = capture.tick_with(&mut io).unwrap();
    assert_eq!(capture.work.awaiting.len(), 1);
    let token = *capture.work.awaiting.keys().next().unwrap();
    assert_eq!(pending.awaiting_floor(), Some(token));
    assert_eq!(pending.allocated_below(), capture.positions.next_token);
    assert!(capture.positions.next_token > token);
}

#[test]
fn terminal_stop_report_carries_actual_h0_watermark() {
    let mut capture =
        SemanticCapture::in_domain(NativeDomainId::mint(), TickLimits::default()).unwrap();
    let before = capture.positions.next_token;
    let report = capture.stop();
    assert_eq!(report.outcomes().len(), 1);
    assert_eq!(report.outcomes()[0].position(), Some(before));
    assert_eq!(capture.positions.next_token, before + 1);
    assert_eq!(report.allocated_below(), capture.positions.next_token);
    assert_eq!(report.awaiting_floor(), None);
    assert!(!report.exhausted());

    let repeated = capture.stop();
    assert!(repeated.outcomes().is_empty());
    assert_eq!(repeated.allocated_below(), capture.positions.next_token);
    assert_eq!(capture.positions.next_token, before + 1);
}

fn retained_joint_quantum(
    io: &mut ScriptIo,
) -> (
    crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    crate::events::EventDrain<crate::events::ScriptedRecords>,
    crate::semantics_edge::resources::SemanticResourcePool,
) {
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let limit = records.len();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::records(
            records
                .into_iter()
                .chain([crate::events::event_bytes(&Default::default())]),
            limit,
        ),
        events,
    );
    let pool = SemanticResourcePool::default();
    let quantum = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        limit,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap_or_else(|reason| panic!("actual retained ordinary collection: {reason:?}"));
    (quantum, drain, pool)
}

#[test]
fn joint_collected_leaf_lifecycle_preserves_capacity_then_routes_later_call_once() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::{RawJointQuantum, RawQuantumRefusal};
    struct Arriving {
        queue: std::rc::Rc<std::cell::RefCell<VecDeque<Vec<u8>>>>,
        taken: usize,
    }
    impl RecordSource for Arriving {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            let record = self.queue.borrow_mut().pop_front();
            self.taken += usize::from(record.is_some());
            record
        }
    }
    impl crate::events::BoundedRecordSource for Arriving {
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
        ) -> anyhow::Result<
            crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>,
        > {
            Err::<crate::events::BoundedRecord<Vec<u8>>, _>(anyhow::anyhow!(
                "this test sets no stop position"
            ))
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let call = io.records.pop_front().unwrap();
    let mut lifecycle = call.base;
    lifecycle.event.event_type = event_type::FORK;
    let queue = std::rc::Rc::new(std::cell::RefCell::new(VecDeque::from([record_bytes(
        &lifecycle,
    )])));
    let events = EventsDomain::test_standin(47);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(Arriving {
            queue: queue.clone(),
            taken: 0,
        }, events);
    let pool = SemanticResourcePool::default();
    let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let ledger_pool = SemanticResourcePool::default();
    let mut adapter = crate::semantics_objects::journal::JournalAdapter::with_ledger(
        crate::semantics_objects::journal::JournalLimits::policy(),
        crate::semantics_objects::journal::StagingLedger::with_resources(ledger_pool.reserver()),
    );
    let mut quantum = RawJointQuantum::collect_bounded_with_adapter(&mut drain, &rows, 4_096, None, &Fault, &producers, |bytes| pool.reserve(bytes), &mut adapter)
    .unwrap();
    let capacities = quantum.retained_capacities();
    let charged = pool.snapshot().charged_bytes;
    let first = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(
        first.outcomes().iter().any(
            |outcome| matches!(outcome, TickOutcome::Other(other) if other.position == Some(1))
        )
    );
    assert_eq!(quantum.pending_h0_records(), 0);
    assert_eq!(quantum.retained_capacities(), capacities);
    // Wait longer than the later H0 pending policy: no provider deadline
    // is created by a lifecycle-only input or empty raw continuation.
    io.now += Duration::from_secs(3);
    assert_eq!(
        quantum
            .continue_collect_with_adapter(
                &mut drain,
                &rows,
                1_024,
                &Fault,
                &producers,
                &mut adapter
            )
            .unwrap()
            .attempted,
        0
    );
    queue
        .borrow_mut()
        .extend([record_bytes(&call.base), record_bytes(&call.base)]);
    assert_eq!(
        quantum
            .continue_collect_with_adapter(
                &mut drain,
                &rows,
                1,
                &Fault,
                &producers,
                &mut adapter
            )
            .unwrap()
            .attempted,
        1
    );
    let returned = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    let routed = returned.calls().next().unwrap();
    assert_eq!(routed.position(), Some(2));
    assert!(matches!(routed.route(), Route::Joined(_)));
    assert_eq!(quantum.retained_capacities(), capacities);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert_eq!(
        quantum.continue_collect_with_adapter(
            &mut drain,
            &rows,
            1,
            &Fault,
            &producers,
            &mut adapter
        ),
        Err(RawQuantumRefusal::H0Active)
    );
    assert_eq!(queue.borrow().len(), 1);
    let empty = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(empty.calls().next().is_none());
    assert_eq!(queue.borrow().len(), 1);
    assert_eq!(quantum.retained_capacities(), capacities);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn joint_collected_leaf_routes_original_records_without_second_collection() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    // Today's collect leaf would consume this unrelated record. The new
    // leaf must leave it queued and route only the original cursor values.
    io.semantic_call("C_Sign", 1, 0);
    let report = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(report.calls().all(|call| {
        call.endpoint().unwrap().file_slot == 0 && matches!(call.route(), Route::Joined(_))
    }));
    assert_eq!(
        report.calls().map(RoutedCall::position).collect::<Vec<_>>(),
        vec![Some(1), Some(2)]
    );
    assert_eq!(report.allocated_below(), capture.positions.next_token);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

fn joint_collected_pending_case(expire: bool) {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.scans = 0;
    io.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    let pending = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(capture.work.awaiting.len(), 1);
    assert_eq!(pending.awaiting_floor(), Some(1));
    assert_eq!(pending.allocated_below(), 2);
    assert_eq!(pending.calls().count(), 0);
    capture.limits.scans = 1;
    io.semantic_call("C_Sign", 1, 0);
    if expire {
        io.now += capture.limits.pending_for;
    }
    let resolved = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(capture.work.awaiting.is_empty());
    assert_eq!(resolved.calls().count(), 1);
    let call = resolved.calls().next().unwrap();
    assert_eq!(call.position(), Some(1));
    assert_eq!(call.endpoint().unwrap().file_slot, 0);
    if expire {
        assert_eq!(call.route(), Route::Unknown(UnknownReason::Unobserved));
    } else {
        assert!(matches!(call.route(), Route::Joined(_)));
    }
    assert_eq!(resolved.awaiting_floor(), None);
    assert_eq!(resolved.allocated_below(), 2);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

#[test]
fn joint_collected_leaf_pending_success_keeps_original_quantum() {
    joint_collected_pending_case(false);
}

#[test]
fn joint_collected_leaf_pending_timeout_keeps_original_quantum() {
    joint_collected_pending_case(true);
}

#[test]
fn joint_collected_leaf_foreign_quantum_is_nonconsuming() {
    let mut source = ScriptIo::small(NativeDomainId::mint());
    source.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, _pool) = retained_joint_quantum(&mut source);
    let mut foreign_io = ScriptIo::small(NativeDomainId::mint());
    let mut foreign = capture(&foreign_io);
    foreign_io.semantic_call("C_Sign", 1, 0);
    assert!(
        foreign
            .tick_collected_with(&mut foreign_io, &mut quantum)
            .is_err()
    );
    assert_eq!(foreign.positions.next_token, 1);
    assert!(foreign.work.awaiting.is_empty());
    assert_eq!(foreign_io.records.len(), 1);
    assert_eq!(quantum.pending_h0_records(), 1);
    assert_eq!(drain.source().remaining(), 1);
    let mut actual = capture(&source);
    let report = actual
        .tick_collected_with(&mut source, &mut quantum)
        .unwrap();
    assert_eq!(report.calls().count(), 1);
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
}

#[test]
fn joint_collected_leaf_pending_fault_preserves_original_call_position() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.limits.scans = 0;
    io.semantic_call("C_SignInit", 0, 0);
    let (mut quantum, drain, pool) = retained_joint_quantum(&mut io);
    let held = pool.snapshot().charged_bytes;
    let pending = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert_eq!(pending.awaiting_floor(), Some(1));
    io.last_health.fault = 1;
    io.semantic_call("C_Sign", 1, 1);
    let lost = capture.tick_collected_with(&mut io, &mut quantum).unwrap();
    assert!(capture.work.awaiting.is_empty());
    assert_eq!(lost.calls().count(), 1);
    let call = lost.calls().next().unwrap();
    assert_eq!(call.position(), Some(1));
    assert_eq!(call.route(), Route::Unknown(UnknownReason::FaultEra));
    assert_eq!(lost.awaiting_floor(), None);
    assert_eq!(io.records.len(), 1);
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(pool.snapshot().charged_bytes, held);
}

#[test]
fn collected_transient_discard_fails_its_quantum_then_recovers() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records, like ring pressure:
    /// the drain reports the loss only after the queued bytes.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Prime: a healthy quantum binds and joins, fault era 0.
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(
        joined
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
    // Failed quantum: one genuine call behind one discarded reservation.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut failed = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
    assert_eq!(shed.calls().count(), 1);
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(
        shed.outcomes().iter().any(|outcome| matches!(
            outcome,
            TickOutcome::Invalidation(loss)
                if matches!(loss.scope(), InvalidationScope::CoverageFailed)
        )),
        "the failed quantum discloses its coverage loss"
    );
    // Recovery: the next healthy quantum audits, re-scans, and joins.
    // Its call carries the unchanged era: a bounded loss raises nothing,
    // so production post-loss records keep era 0 (BPF stamps the live cell).
    io.semantic_call("C_Sign", 0, 0);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let recovered = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert!(
        !capture.coverage.image_failed,
        "a bounded per-quantum loss must not latch coverage"
    );
    assert_eq!(recovered.calls().count(), 1);
    assert!(
        matches!(recovered.calls().next().unwrap().route(), Route::Joined(_)),
        "the post-loss quantum joins against a fresh observation"
    );
}
