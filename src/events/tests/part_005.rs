
/// The 648 form dispatches to the journal consumer (once, never
/// ordinary, never malformed) on both poll paths; its projected
/// payload equals the base END's payload.
#[test]
fn journal_dispatch_accepts_end_length_form() {
    use p11scope_ebpf_common::object_journal::decode_journal_record;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let wire = length_end_wire_twin();
    // Decode-level positive control first.
    let Some(JournalRecord::End(end)) = decode_journal_record(&wire, &rows) else {
        panic!("the 648 form decodes");
    };
    assert!(end.length());
    assert_eq!(end.length_trailer().unwrap().value, 256);
    let expected = project_journal_end_payload(&end, &rows).unwrap();
    // Unbounded poll routes to journal.
    let source = CursorScript::scripted([wire.clone()]);
    let mut drain = EventDrain::over(source);
    let mut journaled = 0;
    let poll = drain.poll_dispatched_quantum(
        Some(2),
        &rows,
        |_| panic!("a tracked 648 END never routes ordinary"),
        |record| {
            let JournalRecord::End(record) = record else {
                panic!("648 routes as END");
            };
            assert!(record.length());
            assert_eq!(record.length_trailer().unwrap().value, 256);
            let projected = project_journal_end_payload(&record, &rows).unwrap();
            assert!(projected.same_decoded_payload(&expected));
            journaled += 1;
            ControlFlow::Continue(())
        },
    );
    assert_eq!(
        poll,
        DispatchPoll {
            attempted: 1,
            backlog: false
        }
    );
    assert_eq!(journaled, 1);
    assert_eq!(drain.malformed(), 0);
    // Bounded poll routes identically.
    let source = CursorScript::scripted([wire]);
    let mut drain = EventDrain::over(source);
    let mut journaled = 0;
    let (reached, backlog) = poll_dispatched_records_to_position(
        &mut drain,
        8,
        Some(2),
        &rows,
        |_| panic!("a tracked 648 END never routes ordinary"),
        |record| {
            let JournalRecord::End(record) = record else {
                panic!("648 routes as END");
            };
            assert!(record.length());
            journaled += 1;
            ControlFlow::Continue(())
        },
    )
    .unwrap();
    assert!(!reached && !backlog);
    assert_eq!(journaled, 1);
    assert_eq!(drain.malformed(), 0);
}

/// The dropped carriers (488/760/600) and every neighbor stay
/// malformed on both poll paths: they reach neither consumer and
/// count exactly once each.
#[test]
fn journal_dispatch_rejects_dropped_carriers_and_neighbors() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let good = length_end_wire_twin();
    let mut wires = Vec::new();
    for len in [488usize, 760, 600, 487, 489, 647, 649] {
        let mut wire = vec![0u8; len];
        let kept = len.min(good.len());
        wire[..kept].copy_from_slice(&good[..kept]);
        wire[2..4].copy_from_slice(&(len as u16).to_le_bytes());
        wires.push(wire);
    }
    for bounded in [false, true] {
        let source = CursorScript::scripted(wires.clone());
        let mut drain = EventDrain::over(source);
        if bounded {
            let (reached, backlog) = poll_dispatched_records_to_position(
                &mut drain,
                8 * wires.len(),
                Some(wires.len() + 1),
                &rows,
                |_| panic!("malformed records never route ordinary"),
                |_| panic!("malformed records never route journal"),
            )
            .unwrap();
            assert!(!reached && !backlog);
        } else {
            let poll = drain.poll_dispatched_quantum(
                Some(wires.len() + 1),
                &rows,
                |_| panic!("malformed records never route ordinary"),
                |_| panic!("malformed records never route journal"),
            );
            assert_eq!(
                poll,
                DispatchPoll {
                    attempted: wires.len(),
                    backlog: false
                }
            );
        }
        assert_eq!(drain.malformed(), wires.len() as u64, "bounded={bounded}");
    }
}

/// Legacy forms route exactly as before: BEGIN/END/compact ENDs to
/// journal, 368/608 records to ordinary, malformed 0. The 648 arm
/// adds a form without moving any existing one.
#[test]
fn journal_dispatch_keeps_legacy_forms() {
    use crate::semantics_objects::journal::tests;
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_BEGIN_BYTES, JOURNAL_END_COMPACT_BYTES, JOURNAL_END_FULL_BYTES, pack_compact_end,
    };
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let function = tests::function_id("C_Sign");
    let begin = tests::begin_bytes(1, 1, function, 0).to_vec();
    assert_eq!(begin.len(), JOURNAL_BEGIN_BYTES);
    let full = tests::end_bytes_absent(&begin_bytes_for_legacy(), 0, tests::ENTRY_NS + 100);
    assert_eq!(full.len(), JOURNAL_END_FULL_BYTES);
    let compact = pack_compact_end(1, 1, full[5], &full[24..])
        .expect("the absent-tail payload is compact eligible")
        .to_vec();
    assert_eq!(compact.len(), JOURNAL_END_COMPACT_BYTES);
    let event_368 = event_bytes(&Event {
        event_type: event_type::CALL,
        slot: 12,
        ..Default::default()
    });
    assert_eq!(event_368.len(), 368);
    let record_608 = ordinary_object_transport_record(12);
    assert_eq!(record_608.len(), 608);
    let source = CursorScript::scripted([begin, full.to_vec(), compact, event_368, record_608]);
    let mut drain = EventDrain::over(source);
    let mut journaled = 0;
    let mut ordinaries = 0;
    let poll = drain.poll_dispatched_quantum(
        Some(8),
        &rows,
        |_| {
            ordinaries += 1;
            ControlFlow::Continue(())
        },
        |_| {
            journaled += 1;
            ControlFlow::Continue(())
        },
    );
    assert_eq!(
        poll,
        DispatchPoll {
            attempted: 5,
            backlog: false
        }
    );
    assert_eq!(journaled, 3, "BEGIN + END + compact END route journal");
    assert_eq!(ordinaries, 2, "368 + 608 route ordinary");
    assert_eq!(drain.malformed(), 0);
}

fn begin_bytes_for_legacy() -> [u8; 224] {
    use crate::semantics_objects::journal::tests;
    let function = tests::function_id("C_Sign");
    tests::begin_bytes(1, 1, function, 0)
}

/// Only a read that finds the ring truly empty marks it as drained: a
/// reserved but uncommitted head also reads as nothing, and records behind it
/// may still come. Later empty reads move the mark.
#[test]
fn drain_empty_read_stamps_drained_at_only_when_truly_empty() {
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;

    let mut busy = CursorScript::scripted([]);
    busy.producer = 8;
    let mut busy = DiscoveryDrain::over_domain(busy, DiscoveryDomain::test_standin(0xd0));
    assert_eq!(busy.drained_at(), None);
    assert!(busy.dequeue().is_none(), "the busy head reads as empty");
    assert_eq!(busy.drained_at(), None, "a busy-head None stamps no drain");

    let mut empty = DiscoveryDrain::over_domain(
        CursorScript::scripted([]),
        DiscoveryDomain::test_standin(0xd1),
    );
    assert!(empty.dequeue().is_none());
    assert_eq!(empty.drained_at(), Some(0));

    let mut consumed = DiscoveryDrain::over_domain(
        CursorScript::scripted([discovery_bytes(&exit)]),
        DiscoveryDomain::test_standin(0xd2),
    );
    assert!(matches!(consumed.dequeue(), Some(DiscoveryItem::Record(_))));
    assert_eq!(consumed.drained_at(), None, "no empty read yet");
    assert!(consumed.dequeue().is_none());
    assert_eq!(consumed.consumed(), 1);
    assert_eq!(
        consumed.drained_at(),
        Some(1),
        "the empty read stamps the drain to consumed"
    );
}

/// A record that was begun and not finished below the stop leaves a doubt in
/// the proof of names, on every way to read calls as on the discovery ring:
/// the calls behind it were never seen.
#[test]
fn an_unfinished_record_below_the_stop_leaves_a_doubt() {
    use crate::attach::detailed_identity::ProofSession;
    let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let go = |_| ControlFlow::Continue(());
    for route in 0..4u8 {
        let proof = ProofSession::test_session();
        let mut script = ScriptedRecords::records([consumed_event(1)], 1);
        script.block_front();
        let mut drain = EventDrain::over_domain(script, proof.test_events_domain());
        drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        let read = match route {
            0 => poll_events_to_position(&mut drain, 8, Some(8), |_| ControlFlow::Continue(())),
            1 => poll_records_to_position(&mut drain, 8, Some(8), |_| ControlFlow::Continue(())),
            2 => poll_object_records_to_position(&mut drain, 8, Some(8), &rows, go),
            _ => poll_dispatched_records_to_position(&mut drain, 8, Some(8), &rows, go, |_| {
                ControlFlow::Continue(())
            }),
        };
        assert!(read.unwrap_err().is::<BoundedDrainError>(), "route {route}");
        assert_eq!(proof.test_epoch(), 1, "route {route}");
        assert_eq!(drain.consumed(), 0, "route {route}");
    }
}
