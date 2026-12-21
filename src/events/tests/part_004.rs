
#[test]
fn detailed_proof_busy_head_is_not_empty() {
    let proof = ProofSession::test_session();
    let _pending = proof.test_pending(7, 9, 10);
    let mut source = CursorScript::scripted([]);
    source.producer = 8;
    let mut drain = DiscoveryDrain::over_domain(source, proof.test_discovery_domain());
    drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
    assert!(drain.dequeue().is_none());
    assert!(discovery_head_pending(&drain));
    assert_eq!(proof.test_horizon(), None);
    drain.source.producer = 0;
    assert!(drain.dequeue().is_none());
    assert_eq!(proof.test_horizon(), Some(100));
}

#[test]
fn detailed_proof_quantum_and_q_boundary_do_not_grant_horizon() {
    for post_q in [false, true] {
        let proof = ProofSession::test_session();
        let _pending = proof.test_pending(7, 9, 10);
        let record = proof_lifecycle(8, 20, DISCOVERY_KIND_EXEC);
        let mut drain = DiscoveryDrain::over_domain(
            CursorScript::scripted([discovery_bytes(&record)]),
            proof.test_discovery_domain(),
        );
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        assert_eq!(
            poll_discovery_to_position(&mut drain, 8, Some(1), |_| ControlFlow::Continue(()))
                .unwrap(),
            (false, true)
        );
        assert_eq!(proof.test_horizon(), None);
        if post_q {
            drain.source.producer = 16;
        }
        assert_eq!(
            poll_discovery_to_position(&mut drain, 8, Some(1), |_| ControlFlow::Continue(()))
                .unwrap(),
            (post_q, false)
        );
        assert_eq!(proof.test_horizon(), if post_q { None } else { Some(100) });
    }
}

#[test]
fn detailed_proof_quiesce_direct_dequeue_invalidates() {
    let proof = ProofSession::test_session();
    let pending = proof.test_pending(7, 9, 10);
    let record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
    let mut drain = DiscoveryDrain::over_domain(
        ScriptedRecords::records([discovery_bytes(&record)], 1),
        proof.test_discovery_domain(),
    );
    drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
    assert_eq!(
        proof.test_problem(pending.id()),
        Some(TraceProofUnknown::ExecChanged)
    );
    assert!(drain.dequeue().is_none());
    assert_eq!(proof.test_horizon(), Some(100));
}

#[test]
fn detailed_proof_stage_and_replay_observe_lifecycle_once() {
    let proof = ProofSession::test_session();
    let _pending = proof.test_pending(7, 9, 10);
    let mut drain = DiscoveryDrain::over_domain(
        ScriptedRecords::records([vec![0]], 1),
        proof.test_discovery_domain(),
    );
    drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
    let mut fifo = ProofSession::test_stage_once(&mut drain);
    assert_eq!(proof.test_epoch(), 1);
    assert!(matches!(fifo.pop(), Some(DiscoveryItem::Malformed)));
    assert_eq!(
        proof.test_epoch(),
        1,
        "replay cannot apply malformed loss twice"
    );
    assert!(drain.dequeue().is_none());
    assert_eq!(proof.test_horizon(), Some(100));
}

#[test]
fn detailed_proof_disabled_tap_has_no_extra_operations() {
    let source = CursorScript::scripted([event_bytes(&Event::default())]);
    let cursor = source.cursor.clone();
    let mut drain = EventDrain::over(source);
    let mut seen = 0;
    drain.poll(Some(2), |_| {
        assert_eq!(cursor.get(), 0);
        seen += 1;
        ControlFlow::Continue(())
    });
    assert_eq!(seen, 1);
    assert_eq!(drain.malformed(), 0);
    // A counting proof clock/source is never installed and performs zero new operations.
}
#[test]
fn detailed_proof_enabled_root_tail_preserves_callback_cursor_and_error() {
    for failed_clock in [false, true] {
        let proof = ProofSession::test_session();
        let pending = proof.test_pending(7, 9, 10);
        if failed_clock {
            proof.test_set_time(u64::MAX);
        }
        let source = CursorScript::scripted([event_bytes(&proof_call(7, 20, 11, 0))]);
        let cursor = source.cursor.clone();
        let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
        drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        let mut tail = OwnedRootTail::new(
            crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
            Instant::now() + Duration::from_secs(1),
        );
        drain.begin_root_tail(&mut tail).unwrap();
        assert!(
            drain
                .poll_root_tail(&mut tail, 1, |_| {
                    assert_eq!(cursor.get(), 0);
                    anyhow::bail!("ordinary callback error")
                })
                .is_err()
        );
        assert_eq!(cursor.get(), 8);
        assert_eq!(proof.test_horizon(), None);
        assert_eq!(
            proof.test_problem(pending.id()),
            Some(TraceProofUnknown::LifecycleLoss)
        );
    }
}
#[test]
fn detailed_proof_disabled_discovery_does_no_new_clock_or_positions() {
    let proof = ProofSession::test_session();
    let before = proof.test_clock_calls();
    let mut drain = DiscoveryDrain::over(CursorScript::scripted([vec![0]]));
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
    assert!(drain.dequeue().is_none());
    assert_eq!(proof.test_clock_calls(), before);
    assert_eq!(drain.source.positions_reads.get(), 0);
    let mut enabled = DiscoveryDrain::over_domain(
        CursorScript::scripted([vec![0]]),
        proof.test_discovery_domain(),
    );
    enabled
        .attach_trace_tap(proof.test_discovery_tap())
        .unwrap();
    assert!(matches!(enabled.dequeue(), Some(DiscoveryItem::Malformed)));
    assert!(enabled.dequeue().is_none());
    assert_eq!(proof.test_clock_calls(), before + 2);
    assert_eq!(enabled.source.positions_reads.get(), 1);
}
#[test]
fn detailed_proof_bounded_discovery_break_and_busy_never_complete() {
    let proof = ProofSession::test_session();
    let seed = proof.test_pending(7, 9, 10);
    let mut drain = DiscoveryDrain::over_domain(
        CursorScript::scripted([discovery_bytes(&proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC))]),
        proof.test_discovery_domain(),
    );
    drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
    let mut callbacks = 0;
    assert_eq!(
        poll_discovery_to_position(&mut drain, 8, None, |_| {
            callbacks += 1;
            assert_eq!(
                proof.test_problem(seed.id()),
                Some(TraceProofUnknown::ExecChanged)
            );
            ControlFlow::Break(())
        })
        .unwrap(),
        (false, true)
    );
    assert_eq!(callbacks, 1);
    assert_eq!(proof.test_horizon(), None);
    assert_eq!(
        poll_discovery_to_position(&mut drain, 8, None, |_| panic!("already consumed")).unwrap(),
        (false, false)
    );
    assert_eq!(proof.test_horizon(), Some(100));
    let other = ProofSession::test_session();
    let _seed = other.test_pending(7, 9, 10);
    let mut source = CursorScript::scripted([]);
    source.producer = 8;
    let mut busy = DiscoveryDrain::over_domain(source, other.test_discovery_domain());
    busy.attach_trace_tap(other.test_discovery_tap()).unwrap();
    assert!(poll_discovery_to_position(&mut busy, 8, None, |_| panic!("reserved head")).is_err());
    assert_eq!(other.test_horizon(), None);
    assert_eq!(other.test_epoch(), 1);
}
fn discovery_bytes(record: &DiscoveryRecord) -> Vec<u8> {
    // SAFETY: the shared repr(C) record is transported as these exact raw
    // bytes by the kernel ring buffer.
    unsafe {
        std::slice::from_raw_parts(
            (record as *const DiscoveryRecord).cast::<u8>(),
            size_of::<DiscoveryRecord>(),
        )
        .to_vec()
    }
}

/// Mutation caught: DISCOVERY is decoded with Event's size/validator or
/// malformed discovery records leak into the Task 6 consumer.
#[test]
fn discovery_decode_is_exact_and_independent_from_events() {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = 7u64 << 32;
    let bytes = discovery_bytes(&record);
    assert_eq!(decode_discovery(&bytes).unwrap().pid_tgid, 7u64 << 32);
    assert!(decode_discovery(&bytes[..bytes.len() - 1]).is_none());
    let mut long = bytes.clone();
    long.push(0);
    assert!(decode_discovery(&long).is_none());

    let mut malformed = record;
    malformed.reserved_tail_zero[0] = 1;
    assert!(decode_discovery(&discovery_bytes(&malformed)).is_none());
}

/// Version metadata must not filter an acquired legacy prefix or compact
/// sparse entries into different ordinals.
#[test]
fn discovery_decode_keeps_legacy_labels_and_sparse_ordinals() {
    use p11scope_ebpf_common::DISCOVERY_KIND_FUNCTION_LIST_RETURN;

    for (major, minor) in [(3, 0), (3, 1), (3, 2), (0, 0), (4, 0), (255, 255)] {
        for populated in [None, Some(0), Some(27), Some(67)] {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
            record.pid_tgid = (7u64 << 32) | 7;
            record.symbol_id = 1;
            record.table_ptr = 0x1000;
            record.version_major = major;
            record.version_minor = minor;
            record.usable_n = 68;
            record.completed_prefix = 68;
            record.pointers_attempted = 68;
            if let Some(ordinal) = populated {
                record.pointers[ordinal] = 0x2000;
            }
            let bytes = discovery_bytes(&record);
            assert_eq!(bytes.len(), 920);
            let decoded = decode_discovery(&bytes).expect("an acquired legacy prefix");
            assert_eq!(
                (decoded.version_major, decoded.version_minor),
                (major, minor)
            );
            if let Some(ordinal) = populated {
                assert_eq!(decoded.pointers[ordinal], 0x2000);
            }
            assert_eq!(
                decoded.pointers.iter().filter(|word| **word != 0).count(),
                usize::from(populated.is_some())
            );
            assert_eq!(decoded.usable_n, 68);
        }
    }
}

/// The wire's global capacity does not authorize a legacy getter to emit
/// wider snapshots than its own bounded acquisition.
#[test]
fn discovery_decode_bounds_prefix_by_acquisition_origin() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
        DISCOVERY_KIND_INTERFACE_RETURN, DISCOVERY_NAME_EXACT_STANDARD,
        DISCOVERY_STATUS_READ_FAILURE, DISCOVERY_VERSION_V3_2,
    };

    for (kind, words, expected) in [
        (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 68, true),
        (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 69, false),
        (DISCOVERY_KIND_FUNCTION_LIST_RETURN, 104, false),
        (DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 104, true),
        (DISCOVERY_KIND_INTERFACE_RETURN, 104, true),
    ] {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = kind;
        record.table_ptr = 0x1000;
        record.usable_n = words;
        record.completed_prefix = words;
        record.pointers_attempted = words;
        record.pointers[usize::from(words) - 1] = 0x2000;
        if kind == DISCOVERY_KIND_INTERFACE_RETURN {
            record.binding_id = 9;
            record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
            record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
            record.selection_version_class = DISCOVERY_VERSION_V3_2;
        } else {
            record.symbol_id = 1;
            record.version_major = 3;
            record.version_minor = 2;
            if kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN {
                record.symbol_id = 2;
                record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
                record.announced_count = 1;
            }
        }
        assert_eq!(
            decode_discovery(&discovery_bytes(&record)).is_some(),
            expected,
            "origin={kind} words={words}"
        );
        if kind != DISCOVERY_KIND_FUNCTION_LIST_RETURN {
            record.pointers_attempted = 105;
            assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        }
    }

    for attempted in [69, 104] {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.symbol_id = 1;
        record.table_ptr = 0x1000;
        record.usable_n = 68;
        record.completed_prefix = 68;
        record.pointers_attempted = attempted;
        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.pointers[67] = 0x2000;
        assert!(
            decode_discovery(&discovery_bytes(&record)).is_none(),
            "legacy attempted={attempted} completed=68"
        );
    }
}

/// Raw ring decoding must keep a nonempty read-failed prefix and its loss
/// flag together instead of rejecting all the successfully acquired words.
#[test]
fn discovery_decode_keeps_nonempty_failed_read_prefix() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_STATUS_READ_FAILURE,
    };

    for completed in [1, 3, 67] {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.pid_tgid = (7u64 << 32) | 7;
        record.symbol_id = 1;
        record.table_ptr = 0x1000;
        record.version_major = 3;
        record.version_minor = 2;
        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.usable_n = completed;
        record.completed_prefix = completed;
        record.pointers_attempted = completed + 1;
        record.pointers[usize::from(completed) - 1] = 0x2000;
        let decoded = decode_discovery(&discovery_bytes(&record))
            .expect("successfully read words survive a failed next-word read");
        assert_eq!(decoded.status_flags, DISCOVERY_STATUS_READ_FAILURE);
        assert_eq!(decoded.usable_n, completed);
        assert_eq!(decoded.completed_prefix, completed);
        assert_eq!(decoded.pointers_attempted, completed + 1);
        assert_eq!(decoded.pointers[usize::from(completed) - 1], 0x2000);
        assert!(
            decoded.pointers[usize::from(completed)..]
                .iter()
                .all(|word| *word == 0)
        );

        record.status_flags = 0;
        record.pointers_attempted = completed;
        assert!(decode_discovery(&discovery_bytes(&record)).is_some());

        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.pointers_attempted = completed + 1;
        record.usable_n = 0;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
        record.usable_n = completed;
        record.pointers[usize::from(completed)] = 0x3000;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }
}

/// A reported 3.2 interface may end after the common 68 words or the
/// 3.0-sized 92 words; neither failed extension erases that prefix.
#[test]
fn discovery_decode_keeps_failed_interface_extensions() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, DISCOVERY_KIND_INTERFACE_RETURN,
        DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_STATUS_READ_FAILURE, DISCOVERY_VERSION_V3_2,
    };

    for kind in [
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
        DISCOVERY_KIND_INTERFACE_RETURN,
    ] {
        for completed in [68, 92] {
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = kind;
            record.pid_tgid = (7u64 << 32) | 7;
            record.table_ptr = 0x1000;
            record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
            record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
            record.usable_n = completed;
            record.completed_prefix = completed;
            record.pointers_attempted = completed + 1;
            record.pointers[usize::from(completed) - 1] = 0x2000;
            if kind == DISCOVERY_KIND_INTERFACE_RETURN {
                record.binding_id = 9;
                record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
                record.selection_version_class = DISCOVERY_VERSION_V3_2;
            } else {
                record.symbol_id = 2;
                record.announced_count = 1;
                record.version_major = 3;
                record.version_minor = 2;
            }
            let decoded = decode_discovery(&discovery_bytes(&record))
                .expect("a readable prefix survives an unreadable interface extension");
            assert_eq!(decoded.usable_n, completed);
            assert_eq!(decoded.pointers[usize::from(completed) - 1], 0x2000);
            assert_eq!(decoded.status_flags, DISCOVERY_STATUS_READ_FAILURE);
        }
    }
}

/// A usable prefix does not relabel unknown interface metadata as a known
/// version that could qualify for selection authority downstream.
#[test]
fn discovery_decode_keeps_unknown_interface_version_class() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_INTERFACE_RETURN, DISCOVERY_NAME_EXACT_STANDARD, DISCOVERY_VERSION_OTHER,
    };

    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.binding_id = 9;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_OTHER;
    record.table_ptr = 0x1000;
    record.usable_n = 68;
    record.completed_prefix = 68;
    record.pointers_attempted = 68;
    record.pointers[67] = 0x2000;
    let decoded = decode_discovery(&discovery_bytes(&record))
        .expect("unknown metadata retains the acquired common prefix");
    assert_eq!(decoded.selection_version_class, DISCOVERY_VERSION_OTHER);
    assert_eq!(decoded.usable_n, 68);
    assert_eq!(decoded.pointers[67], 0x2000);
}

/// Partial prefixes do not relax private-hook, field ownership, or raw
/// buffer bounds when records cross the actual events decoder.
#[test]
fn discovery_decode_rejects_malformed_partial_prefix_twins() {
    use p11scope_ebpf_common::{
        DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
        DISCOVERY_NAME_OTHER, DISCOVERY_STATUS_READ_FAILURE,
    };

    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = 1;
    record.table_ptr = 0x1000;
    record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
    record.pointers_attempted = 4;
    record.completed_prefix = 3;
    record.usable_n = 3;
    record.pointers[2] = 0x2000;
    assert!(decode_discovery(&discovery_bytes(&record)).is_some());

    for mutate in [
        |value: &mut DiscoveryRecord| value.symbol_id = 0,
        |value: &mut DiscoveryRecord| value.usable_n = 2,
        |value: &mut DiscoveryRecord| value.usable_n = 4,
        |value: &mut DiscoveryRecord| value.pointers_attempted = 2,
        |value: &mut DiscoveryRecord| value.pointers_attempted = 105,
        |value: &mut DiscoveryRecord| value.pointers[3] = 0x3000,
        |value: &mut DiscoveryRecord| value.reserved_zero[0] = 1,
    ] {
        let mut malformed = record;
        mutate(&mut malformed);
        assert!(decode_discovery(&discovery_bytes(&malformed)).is_none());
    }
    let bytes = discovery_bytes(&record);
    assert!(decode_discovery(&bytes[..919]).is_none());
    let mut oversized = bytes;
    oversized.push(0);
    assert!(decode_discovery(&oversized).is_none());

    record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    record.symbol_id = 2;
    record.name_class = DISCOVERY_NAME_OTHER;
    record.announced_count = 1;
    assert!(decode_discovery(&discovery_bytes(&record)).is_none());
}

#[test]
fn exec_task_decode_keeps_920_byte_transport_and_private_finite_class() {
    let mut record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
    for class in 0..=2 {
        record.case_id = class;
        let bytes = discovery_bytes(&record);
        assert_eq!(bytes.len(), 920);
        assert_eq!(bytes[865], class);
        assert_eq!(decode_discovery(&bytes).unwrap().case_id, class);
        assert!(decode_discovery(&bytes[..919]).is_none());
        let mut long = bytes;
        long.push(0);
        assert!(decode_discovery(&long).is_none());
    }
    for class in 3..=u8::MAX {
        record.case_id = class;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }
    record.case_id = 1;
    for pid_tgid in [0, 7 << 32, (7 << 32) | 8, (1 << 63) | (1 << 31)] {
        record.pid_tgid = pid_tgid;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }
    record.pid_tgid = (7 << 32) | 7;
    record.reserved_tail_zero[0] = 1;
    assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    record.reserved_tail_zero[0] = 0;
    record.announced_count = 1;
    assert!(decode_discovery(&discovery_bytes(&record)).is_none());
}

#[test]
fn exec_generation_decode_retains_only_the_bounded_private_ticket() {
    let mut record = proof_lifecycle(7, 9, DISCOVERY_KIND_EXEC);
    for ticket in [0, 1, p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT] {
        record.binding_id = ticket;
        let bytes = discovery_bytes(&record);
        assert_eq!(bytes.len(), 920);
        assert_eq!(&bytes[912..920], &ticket.to_ne_bytes());
        assert_eq!(decode_discovery(&bytes).unwrap().binding_id, ticket);
        let mut reserved = record;
        reserved.reserved_zero[0] = 1;
        assert!(decode_discovery(&discovery_bytes(&reserved)).is_none());
    }
    for ticket in [
        p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT + 1,
        u64::MAX,
    ] {
        record.binding_id = ticket;
        assert!(decode_discovery(&discovery_bytes(&record)).is_none());
    }
    record.binding_id = 1;
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    assert!(decode_discovery(&discovery_bytes(&record)).is_none());
}

/// Regression: one retained reader advances through backlog once, rejects
/// malformed bytes once, and stays empty after the queue is consumed.
#[test]
fn retained_discovery_consumer_spans_valid_malformed_backlog_and_empty_polls() {
    let mut first: DiscoveryRecord = unsafe { std::mem::zeroed() };
    first.kind = DISCOVERY_KIND_LEADER_EXIT;
    first.pid_tgid = 7u64 << 32;
    let mut second = first;
    second.pid_tgid = 11u64 << 32;
    let records = [
        discovery_bytes(&first),
        vec![0u8; 3],
        discovery_bytes(&second),
    ];
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records(records, 3));

    let Some(DiscoveryItem::Record(record)) = drain.dequeue() else {
        panic!("first valid discovery record was not dequeued");
    };
    assert_eq!(record.pid_tgid, 7u64 << 32);
    assert_eq!(drain.source().remaining(), 2, "backlog stays on one cursor");
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
    assert_eq!(drain.source().remaining(), 1);
    let Some(DiscoveryItem::Record(record)) = drain.dequeue() else {
        panic!("second valid discovery record was not dequeued");
    };
    assert_eq!(record.pid_tgid, 11u64 << 32);
    assert_eq!(drain.source().remaining(), 0);
    assert!(drain.dequeue().is_none());
    assert!(drain.dequeue().is_none());
}

fn consumed_discovery_record(pid_tgid: u64) -> Vec<u8> {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = pid_tgid;
    discovery_bytes(&record)
}

/// RED twin: every discovery dequeue counts toward the cross-check,
/// valid and malformed alike; empty reads count nothing.
#[test]
fn discovery_dequeue_counts_every_taken_record() {
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
        [
            consumed_discovery_record(7u64 << 32),
            vec![7u8; 3],
            consumed_discovery_record(11u64 << 32),
        ],
        3,
    ));
    assert_eq!(drain.consumed(), 0);
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
    assert_eq!(drain.consumed(), 1);
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Malformed)));
    assert_eq!(drain.consumed(), 2);
    assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_))));
    assert_eq!(drain.consumed(), 3);
    assert!(drain.dequeue().is_none());
    assert!(drain.dequeue().is_none());
    assert_eq!(drain.consumed(), 3);
}

/// RED twin: the bounded discovery poll counts each delivered item,
/// including the one a breaking callback already took.
#[test]
fn discovery_bounded_poll_counts_delivered_items() {
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
        [
            consumed_discovery_record(7u64 << 32),
            consumed_discovery_record(11u64 << 32),
        ],
        2,
    ));
    let (post_q, backlog) =
        poll_discovery_to_position(&mut drain, 16, Some(8), |_| ControlFlow::Continue(())).unwrap();
    assert_eq!((post_q, backlog), (false, false));
    assert_eq!(drain.consumed(), 2);

    let mut drain = DiscoveryDrain::over(ScriptedRecords::records(
        [
            consumed_discovery_record(7u64 << 32),
            consumed_discovery_record(11u64 << 32),
        ],
        2,
    ));
    let (post_q, backlog) =
        poll_discovery_to_position(&mut drain, 16, Some(8), |_| ControlFlow::Break(())).unwrap();
    assert_eq!((post_q, backlog), (false, true));
    assert_eq!(drain.consumed(), 1);
}

fn consumed_event(slot: u32) -> Vec<u8> {
    event_bytes(&Event {
        event_type: event_type::CALL,
        slot,
        ..Default::default()
    })
}

/// RED twin: the live poll counts every taken record — valid,
/// malformed, and the one a breaking callback already took.
#[test]
fn events_poll_counts_valid_malformed_and_break() {
    let mut drain = EventDrain::over(ScriptedRecords::records(
        [consumed_event(1), vec![7u8; 3], consumed_event(2)],
        3,
    ));
    assert!(!drain.poll(Some(8), |_| ControlFlow::Continue(())));
    assert_eq!(drain.malformed(), 1);
    assert_eq!(drain.consumed(), 3);

    let mut drain = EventDrain::over(ScriptedRecords::records(
        [consumed_event(1), consumed_event(2)],
        2,
    ));
    assert!(drain.poll(Some(8), |_| ControlFlow::Break(())));
    assert_eq!(drain.consumed(), 1);
}

/// RED twin: the whole-record poll counts like the live poll.
#[test]
fn events_poll_records_counts() {
    let mut drain = EventDrain::over(ScriptedRecords::records(
        [consumed_event(1), vec![7u8; 3]],
        2,
    ));
    assert!(!drain.poll_records(Some(8), |_| ControlFlow::Continue(())));
    assert_eq!(drain.consumed(), 2);
}

/// RED twin: the object poll counts every taken record; decode
/// failures still spent the take.
#[test]
fn events_poll_object_records_counts() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let mut drain = EventDrain::over(ScriptedRecords::records([vec![7u8; 3]], 1));
    assert!(!drain.poll_object_records(Some(8), &rows, |_| ControlFlow::Continue(())));
    assert_eq!(drain.consumed(), 1);
}

/// RED twin: the dispatch poll counts every taken record once.
#[test]
fn events_poll_dispatched_quantum_counts() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let mut drain = EventDrain::over(ScriptedRecords::records(
        [consumed_event(1), vec![7u8; 3]],
        2,
    ));
    let outcome = drain.poll_dispatched_quantum(
        Some(8),
        &rows,
        |_| ControlFlow::Continue(()),
        |_| ControlFlow::Continue(()),
    );
    assert!(!outcome.backlog);
    assert_eq!(outcome.attempted, 2);
    assert_eq!(drain.consumed(), 2);
}

/// RED twin: the root-tail poll counts every reduced record.
#[test]
fn events_root_tail_counts_reduced_records() {
    let domain = EventsDomain::test_standin(0xc011);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::records([consumed_event(1), consumed_event(2)], 2),
        domain.clone(),
    );
    let (progress, seen) = root_tail_to_end(&mut drain, domain);
    assert_eq!(progress.unwrap(), RootTailProgress::Reached);
    assert_eq!(seen.len(), 2);
    assert_eq!(drain.consumed(), 2);
}

/// RED twin: every bounded terminal poll counts what it delivers.
#[test]
fn events_bounded_polls_count_delivered_items() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    for route in 0..4u8 {
        let mut drain = EventDrain::over_test_domain(
            ScriptedRecords::records([consumed_event(1), vec![7u8; 3]], 2),
            0xc0de,
        );
        match route {
            0 => {
                let (post_q, backlog) =
                    poll_events_to_position(&mut drain, 16, Some(8), |_| ControlFlow::Continue(()))
                        .unwrap();
                assert_eq!((post_q, backlog), (false, false));
            }
            1 => {
                let (post_q, backlog) =
                    poll_records_to_position(
                        &mut drain,
                        16,
                        Some(8),
                        |_| ControlFlow::Continue(()),
                    )
                    .unwrap();
                assert_eq!((post_q, backlog), (false, false));
            }
            2 => {
                let (post_q, backlog) =
                    poll_object_records_to_position(&mut drain, 16, Some(8), &rows, |_| {
                        ControlFlow::Continue(())
                    })
                    .unwrap();
                assert_eq!((post_q, backlog), (false, false));
            }
            _ => {
                let (post_q, backlog) = poll_dispatched_records_to_position(
                    &mut drain,
                    16,
                    Some(8),
                    &rows,
                    |_| ControlFlow::Continue(()),
                    |_| ControlFlow::Continue(()),
                )
                .unwrap();
                assert_eq!((post_q, backlog), (false, false));
            }
        }
        assert_eq!(drain.consumed(), 2, "route {route} undercounts");
    }
}

/// RED twin: staged-but-unpopped items left the ring, so the
/// ring-exit total counts them while `consumed` waits for the pop.
#[test]
fn staged_ring_exited_counts_queue_before_the_pop() {
    let pushed = vec![consumed_event(1), consumed_event(2), consumed_event(3)];
    let mut drain = staged_script(pushed, 3, 1024, 1024 * 1024);
    assert_eq!(drain.consumed(), 0);
    assert_eq!(drain.ring_exited(), 0);
    let outcome = drain.stage_events(2, None);
    assert_eq!(outcome.staged, 2);
    assert_eq!(drain.consumed(), 0);
    assert_eq!(drain.ring_exited(), 2);
    assert!(drain.poll(Some(2), |_| ControlFlow::Continue(())));
    assert_eq!(drain.consumed(), 2);
    assert_eq!(drain.ring_exited(), 2);
    assert!(!drain.poll(Some(2), |_| ControlFlow::Continue(())));
    assert_eq!(drain.consumed(), 3);
    assert_eq!(drain.ring_exited(), 3);
}

// ------------------------------------------------------------------
// END+length dispatch twins (v0.8.0 keymeta Task 2, spec §8.3).
// ------------------------------------------------------------------

/// A tracked absent-tail C_Sign END (632 bytes) extended with a valid
/// S trailer into the 648-byte END+length form, via the actual
/// journal fixtures (no hand-built payload).
fn length_end_wire_twin() -> Vec<u8> {
    use crate::semantics_objects::journal::tests;
    use p11scope_ebpf_common::evidence_table::{
        LENGTH_KIND_SCELL, LENGTH_STATUS_OK, LENGTH_TRAILER_VERSION,
    };
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_END_FULL_BYTES, JOURNAL_END_LENGTH_BYTES, LengthTrailer,
    };
    let function = tests::function_id("C_Sign");
    let begin = tests::begin_bytes(1, 1, function, 0);
    let mut full = tests::end_bytes_absent(&begin, 0, tests::ENTRY_NS + 100);
    // The fixture leaves the payload's target function zero; the
    // producer fills it from START, and the trailer row-match reads
    // it (payload offset 108: Event.target_function).
    full[24 + 108..24 + 112].copy_from_slice(&function.to_le_bytes());
    let trailer = LengthTrailer {
        version: LENGTH_TRAILER_VERSION,
        kind: LENGTH_KIND_SCELL,
        status: LENGTH_STATUS_OK,
        reserved: [0; 4],
        value: 256,
    };
    // SAFETY: the frozen repr(C) trailer holds only initialized
    // integer fields; its exact 16-byte layout is pinned in
    // ebpf-common, and the journal validator re-checks it below.
    let trailer_bytes: &[u8] =
        unsafe { std::slice::from_raw_parts((&trailer as *const LengthTrailer).cast::<u8>(), 16) };
    let mut wire = vec![0u8; JOURNAL_END_LENGTH_BYTES];
    wire[..JOURNAL_END_FULL_BYTES].copy_from_slice(&full);
    wire[2..4].copy_from_slice(&(JOURNAL_END_LENGTH_BYTES as u16).to_le_bytes());
    wire[JOURNAL_END_FULL_BYTES..].copy_from_slice(trailer_bytes);
    wire
}
