
#[test]
fn terminal_drain_bound_is_sixteen_live_quanta() {
    assert_eq!(TERMINAL_DRAIN_BOUND, 16 * LIVE_POLL_QUANTUM);
    assert_eq!(TERMINAL_DRAIN_BOUND, 65536);
}

#[test]
fn malformed_counter_saturates_instead_of_wrapping() {
    // LOW: published counters saturate — a wrap would corrupt evidence
    // and a debug overflow would abort the capture mid-drain.
    let mut drain = EventDrain::over(ScriptedRecords::records([vec![0u8; 3]], 1));
    drain.malformed = u64::MAX;
    drain.poll(None, |_| ControlFlow::Continue(()));
    assert_eq!(drain.malformed(), u64::MAX);
}

#[test]
fn dispatched_raw_malformed_saturation_is_counter_unprovable() {
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(7)
        }
    }
    let events = EventsDomain::test_standin(46);
    let producers = crate::attach::SessionDrainProducers::test_pair(
        crate::attach::capture::NativeDomainId::mint(),
        events.clone(),
    );
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
    drain.malformed = u64::MAX;
    let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
    let quantum = crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let (records, failed) = quantum.h0_input(producers.native_domain(), 1_024).unwrap();
    assert!(records.is_empty());
    assert!(
        failed,
        "a saturated malformed counter cannot certify an empty clean poll"
    );
    assert_eq!(drain.malformed(), u64::MAX);
}

/// One record past the quantum, then a record the poll must never take.
#[test]
fn poll_stops_at_its_quantum_and_reports_the_backlog() {
    let events = (0..=LIVE_POLL_QUANTUM).map(|_| sample_event());
    let mut drain = EventDrain::over(ScriptedRecords::events(events, LIVE_POLL_QUANTUM));

    let (seen, backlog) = counting_poll(&mut drain, Some(LIVE_POLL_QUANTUM));

    assert_eq!(seen, LIVE_POLL_QUANTUM);
    assert!(backlog, "a quantum stop is a backlog, not an empty ring");
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(drain.malformed(), 0);
}

/// Producers detached, the drain is finite: `None` reads the ring whole
/// and reports no backlog.
#[test]
fn poll_without_a_quantum_reads_the_ring_empty() {
    let events = (0..LIVE_POLL_QUANTUM + 3).map(|_| sample_event());
    let mut drain = EventDrain::over(ScriptedRecords::events(events, usize::MAX));

    let (seen, backlog) = counting_poll(&mut drain, None);

    assert_eq!(seen, LIVE_POLL_QUANTUM + 3);
    assert!(!backlog);
    assert_eq!(drain.source().remaining(), 0);
}

#[test]
fn a_breaking_callback_stops_the_poll_at_once_with_the_rest_queued() {
    let events = (0..3).map(|_| sample_event());
    let mut drain = EventDrain::over(ScriptedRecords::events(events, 1));

    let backlog = drain.poll(Some(LIVE_POLL_QUANTUM), |_| ControlFlow::Break(()));

    assert!(backlog);
    assert_eq!(drain.source().remaining(), 2);
}

/// A malformed record is one dequeue of work like any other: it counts
/// against the quantum and is reported, never skipped over for free.
#[test]
fn malformed_records_count_against_the_quantum() {
    let records = vec![
        to_bytes(&sample_event()),
        vec![0u8; 3],
        to_bytes(&sample_event()),
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(records, 2));

    let (seen, backlog) = counting_poll(&mut drain, Some(2));

    assert_eq!(seen, 1);
    assert_eq!(drain.malformed(), 1);
    assert!(backlog);
    assert_eq!(drain.source().remaining(), 1);
}

#[test]
fn correct_size_round_trips_field_values() {
    let ev = sample_event();
    let decoded = decode(&to_bytes(&ev)).expect("correct-size bytes must decode");
    assert_eq!(decoded.ts_ns, ev.ts_ns);
    assert_eq!(decoded.duration_ns, ev.duration_ns);
    assert_eq!(decoded.pid_tgid, ev.pid_tgid);
    assert_eq!(decoded.cgroup_id, ev.cgroup_id);
    assert_eq!(decoded.session, ev.session);
    assert_eq!(decoded.mechanism, ev.mechanism);
    assert_eq!(decoded.rv, ev.rv);
    assert_eq!(decoded.slot, ev.slot);
    assert_eq!(decoded.user_type, ev.user_type);
}

#[test]
fn short_slice_is_rejected() {
    let bytes = to_bytes(&sample_event());
    assert!(decode(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn oversized_slice_is_rejected() {
    let mut bytes = to_bytes(&sample_event());
    bytes.push(0);
    assert!(decode(&bytes).is_none());
}

#[test]
fn empty_slice_is_rejected() {
    assert!(decode(&[]).is_none());
}

use crate::attach::detailed_identity::{ProofSession, TraceProofUnknown};
use p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
use std::time::{Duration, Instant};
fn proof_call(pid: u32, ts: u64, cookie: u64, exec: u64) -> Event {
    Event {
        pid_tgid: u64::from(pid) << 32,
        ts_ns: ts,
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id: exec,
        },
        ..Event::default()
    }
}
fn proof_lifecycle(pid: u32, ts: u64, kind: u8) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = ts;
    record.kind = kind;
    record
}
fn cgroup_proof_cursor_fixture() -> (
    ProofSession,
    crate::process::ProcessView,
    crate::attach::detailed_identity::CgroupCandidate,
) {
    let scope = crate::attach::Scope::Cgroup {
        id: 1,
        path: "/retained-only".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap()),
    };
    let proof = ProofSession::test_scope(&scope, true);
    proof.test_set_time(100);
    let view =
        crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), std::process::id())
            .unwrap();
    let mut work =
        crate::attach::detailed_identity::TraceWorkTicket::test_new(proof.clone(), 100, 5_000_100);
    let candidate = proof.register_cgroup(&view, &mut work).unwrap();
    proof.test_set_time(200);
    (proof, view, candidate)
}
fn projected_end_wire(event: &Event, compact: bool) -> Vec<u8> {
    use p11scope_ebpf_common::object_journal::*;
    let mut wire = vec![0u8; JOURNAL_END_FULL_BYTES];
    wire[..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    wire[2..4].copy_from_slice(&(JOURNAL_END_FULL_BYTES as u16).to_le_bytes());
    wire[4] = JOURNAL_KIND_END;
    wire[5] = JOURNAL_END_TAIL_ABSENT;
    wire[8..16].copy_from_slice(&1u64.to_le_bytes());
    wire[16..24].copy_from_slice(&1u64.to_le_bytes());
    wire[24..24 + 368].copy_from_slice(&event_bytes(event));
    if compact {
        pack_compact_end(1, 1, JOURNAL_END_TAIL_ABSENT, &wire[24..])
            .expect("small source payload is compact eligible")
            .to_vec()
    } else {
        wire
    }
}

// Authored future-producer wire only: obtain the exact existing completed
// payload first, then mark it ordinary and clear the journal identity.
// This exercises transport decoding without activating a producer.
fn unjournaled_end_fixture(absent: bool, compact: bool) -> (Vec<u8>, DecodedEventRecord) {
    use crate::semantics_objects::journal::tests;
    use p11scope_ebpf_common::object_journal::{JOURNAL_END_UNJOURNALED, pack_compact_end};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, publish_object_descriptors};
    let rows = publish_object_descriptors();
    let function = tests::function_id(if absent { "C_Sign" } else { "C_CreateObject" });
    let begin = tests::begin_bytes(1, 1, function, 0);
    let full = if absent {
        tests::end_bytes_absent(&begin, 0, tests::ENTRY_NS + 100)
    } else {
        tests::end_bytes(&begin, OBJECT_ACTION_CREATE, 0, tests::ENTRY_NS + 100)
    };
    let JournalRecord::End(end) = decode_journal_record(&full, &rows).unwrap() else {
        panic!("existing completed payload fixture")
    };
    let expected = project_journal_end_payload(&end, &rows).unwrap();
    let mut wire = if compact {
        pack_compact_end(1, 1, full[5], &full[24..])
            .unwrap()
            .to_vec()
    } else {
        full.to_vec()
    };
    wire[5] |= JOURNAL_END_UNJOURNALED;
    wire[8..24].fill(0);
    (wire, expected)
}

#[test]
fn unjournaled_end_is_exact_ordinary_once_before_live_and_q_callbacks() {
    use crate::semantics_objects::journal::JournalIngestItem;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    for absent in [false, true] {
        for compact in [false, true] {
            let (wire, expected) = unjournaled_end_fixture(absent, compact);
            for bounded in [false, true] {
                let source = CursorScript::scripted([wire.clone()]);
                let cursor = source.cursor.clone();
                let mut drain = EventDrain::over(source);
                let mut staged = Vec::new();
                let mut ordinary = |decoded: DecodedEventRecord| {
                    assert!(decoded.same_decoded_payload(&expected));
                    assert!(decoded.joint_resource.is_none());
                    assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                    staged.push(JournalIngestItem::Ordinary(decoded));
                    ControlFlow::Continue(())
                };
                if bounded {
                    assert_eq!(
                        poll_dispatched_records_to_position(
                            &mut drain,
                            8,
                            Some(2),
                            &rows,
                            &mut ordinary,
                            |_| panic!("unjournaled END cannot acquire a journal key"),
                        )
                        .unwrap(),
                        (false, false)
                    );
                } else {
                    assert_eq!(
                        drain.poll_dispatched_quantum(Some(2), &rows, &mut ordinary, |_| panic!(
                            "unjournaled END cannot enter journal sightings"
                        ),),
                        DispatchPoll {
                            attempted: 1,
                            backlog: false
                        }
                    );
                }
                assert_eq!(staged.len(), 1);
                assert!(matches!(staged[0], JournalIngestItem::Ordinary(_)));
                assert_eq!(cursor.get(), 8);
                assert_eq!(drain.malformed(), 0);
            }
        }
    }
}

#[test]
fn unjournaled_end_identity_flags_and_tail_refusals_are_atomic() {
    use crate::semantics_objects::journal::tests;
    use p11scope_ebpf_common::object_journal::{JOURNAL_END_TAIL_ABSENT, JOURNAL_END_UNJOURNALED};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    for compact in [false, true] {
        let (good, _) = unjournaled_end_fixture(false, compact);
        // Positive control rejects a decoder that simply refuses all
        // new flags while making every malformed-input twin pass.
        assert!(matches!(
            decode_journal_record(&good, &rows),
            Some(JournalRecord::End(_))
        ));
        let mut cases = Vec::new();
        for (thread, sequence) in [(1u64, 0u64), (0, 1), (1, 1)] {
            let mut bad = good.clone();
            bad[8..16].copy_from_slice(&thread.to_le_bytes());
            bad[16..24].copy_from_slice(&sequence.to_le_bytes());
            cases.push(bad);
        }
        let mut unknown_flag = good.clone();
        unknown_flag[5] |= 0x08;
        cases.push(unknown_flag);
        let mut absent_with_tail = good.clone();
        absent_with_tail[5] |= JOURNAL_END_TAIL_ABSENT;
        cases.push(absent_with_tail);
        let mut bad_tail = good.clone();
        let tail = if compact { 24 + 368 - 160 } else { 24 + 368 };
        bad_tail[tail] = 0xff;
        cases.push(bad_tail);
        let mut flagged_begin = tests::begin_bytes(1, 1, tests::function_id("C_CreateObject"), 0);
        flagged_begin[5] = JOURNAL_END_UNJOURNALED;
        cases.push(flagged_begin.to_vec());
        for bad in cases {
            assert!(decode_journal_record(&bad, &rows).is_none());
            for bounded in [false, true] {
                let source = CursorScript::scripted([bad.clone()]);
                let cursor = source.cursor.clone();
                let mut drain = EventDrain::over(source);
                if bounded {
                    assert_eq!(
                        poll_dispatched_records_to_position(
                            &mut drain,
                            8,
                            Some(1),
                            &rows,
                            |_| panic!("malformed envelope cannot leak an ordinary prefix"),
                            |_| panic!("malformed envelope cannot acquire journal authority"),
                        )
                        .unwrap(),
                        (false, true)
                    );
                } else {
                    assert_eq!(
                        drain.poll_dispatched_quantum(
                            Some(1),
                            &rows,
                            |_| panic!("malformed envelope cannot leak an ordinary prefix"),
                            |_| panic!("malformed envelope cannot acquire journal authority"),
                        ),
                        DispatchPoll {
                            attempted: 1,
                            backlog: true
                        }
                    );
                }
                assert_eq!(cursor.get(), 8);
                assert_eq!(drain.malformed(), 1);
            }
        }
    }
}

#[test]
fn unjournaled_break_and_quantum_preserve_wire_order() {
    use p11scope_ebpf_common::object_journal::JOURNAL_END_UNJOURNALED;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    for compact in [false, true] {
        let (unjournaled, expected) = unjournaled_end_fixture(false, compact);
        let mut tracked = unjournaled.clone();
        tracked[5] &= !JOURNAL_END_UNJOURNALED;
        tracked[8..16].copy_from_slice(&1u64.to_le_bytes());
        tracked[16..24].copy_from_slice(&1u64.to_le_bytes());
        let ordinary = record_bytes(&expected.base);
        for bounded in [false, true] {
            let source =
                CursorScript::scripted([unjournaled.clone(), tracked.clone(), ordinary.clone()]);
            let cursor = source.cursor.clone();
            let mut drain = EventDrain::over(source);
            let delivered = std::cell::RefCell::new(Vec::new());
            for (index, quantum) in [4, 1, 2].into_iter().enumerate() {
                let mut on_ordinary = |record: DecodedEventRecord| {
                    assert_ne!(index, 1);
                    assert_eq!(record_bytes(&record.base), record_bytes(&expected.base));
                    assert_eq!(record.object.is_some(), index == 0);
                    assert!(record.joint_resource.is_none());
                    assert_eq!(cursor.get(), (index + usize::from(bounded)) * 8);
                    delivered.borrow_mut().push("ordinary");
                    if index == 0 {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                };
                let mut on_journal = |record| {
                    assert_eq!(index, 1);
                    assert!(matches!(record, JournalRecord::End(_)));
                    assert_eq!(cursor.get(), (index + usize::from(bounded)) * 8);
                    delivered.borrow_mut().push("journal");
                    ControlFlow::Continue(())
                };
                if bounded {
                    assert_eq!(
                        poll_dispatched_records_to_position(
                            &mut drain,
                            24,
                            Some(quantum),
                            &rows,
                            &mut on_ordinary,
                            &mut on_journal,
                        )
                        .unwrap(),
                        (false, index < 2)
                    );
                } else {
                    assert_eq!(
                        drain.poll_dispatched_quantum(
                            Some(quantum),
                            &rows,
                            &mut on_ordinary,
                            &mut on_journal,
                        ),
                        DispatchPoll {
                            attempted: 1,
                            backlog: index < 2
                        }
                    );
                }
                assert_eq!(cursor.get(), (index + 1) * 8);
            }
            assert_eq!(delivered.into_inner(), ["ordinary", "journal", "ordinary"]);
            assert_eq!(drain.malformed(), 0);
        }
    }
}

#[test]
fn dispatched_end_payload_full_compact_and_absent_are_exact() {
    use crate::semantics_objects::journal::tests::{
        ENTRY_NS, begin_bytes, end_bytes, end_bytes_absent, function_id,
    };
    use p11scope_ebpf_common::object_journal::pack_compact_end;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, publish_object_descriptors};
    let rows = publish_object_descriptors();
    for absent in [false, true] {
        let function = function_id(if absent { "C_Sign" } else { "C_CreateObject" });
        let begin = begin_bytes(1, 1, function, 0);
        let full = if absent {
            end_bytes_absent(&begin, 0, ENTRY_NS + 100)
        } else {
            end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
        };
        for compact in [false, true] {
            let wire = if compact {
                pack_compact_end(1, 1, full[5], &full[24..])
                    .expect("fixed input has zero compact span")
                    .to_vec()
            } else {
                full.to_vec()
            };
            let JournalRecord::End(end) = decode_journal_record(&wire, &rows).unwrap() else {
                panic!("actual END transport")
            };
            let projected = project_journal_end_payload(&end, &rows).unwrap();
            assert_eq!(record_bytes(&projected.base), full[24..24 + 368]);
            if absent {
                assert!(projected.object.is_none());
            } else {
                assert_eq!(projected.object.unwrap().tail_bytes(), &full[24 + 368..]);
            }
            let mut drain = EventDrain::over(ScriptedRecords::records([wire], 1));
            let mut calls = 0;
            let poll = drain.poll_dispatched_quantum(
                Some(1),
                &rows,
                |_| panic!("END must not be delivered again as ordinary wire"),
                |record| {
                    assert!(matches!(record, JournalRecord::End(_)));
                    calls += 1;
                    ControlFlow::Continue(())
                },
            );
            assert_eq!(
                poll,
                DispatchPoll {
                    attempted: 1,
                    backlog: true
                }
            );
            assert_eq!(calls, 1);
            assert_eq!(drain.malformed(), 0);
        }
    }
}

#[test]
fn dispatched_attempts_include_malformed_and_keep_wire_callbacks_disjoint() {
    use crate::semantics_objects::journal::tests::{
        COOKIE, ENTRY_NS, EXEC, abandon_bytes, begin_bytes, end_bytes_absent, function_id,
    };
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    let second = begin_bytes(2, 1, function_id("C_Sign"), 0);
    let abandon = abandon_bytes(2, 1, 1, (COOKIE, EXEC));
    let lifecycle = Event {
        event_type: event_type::FORK,
        ..Event::default()
    };
    let records = [
        begin.to_vec(),
        vec![0xff; 3],
        event_bytes(&lifecycle),
        end.to_vec(),
        second.to_vec(),
        abandon.to_vec(),
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(records, 6));
    let ordinary = std::cell::Cell::new(0usize);
    let journal = std::cell::Cell::new(0usize);
    let completed = std::cell::Cell::new(0usize);
    for expected_journal in [1, 4] {
        let poll = drain.poll_dispatched_quantum(
            Some(3),
            &rows,
            |record| {
                assert_eq!(record.base.event.event_type, event_type::FORK);
                ordinary.set(ordinary.get() + 1);
                ControlFlow::Continue(())
            },
            |record| {
                journal.set(journal.get() + 1);
                if let JournalRecord::End(end) = record {
                    assert_eq!(
                        project_journal_end_payload(&end, &rows)
                            .unwrap()
                            .base
                            .event
                            .event_type,
                        event_type::CALL
                    );
                    completed.set(completed.get() + 1);
                }
                ControlFlow::Continue(())
            },
        );
        assert_eq!(
            poll,
            DispatchPoll {
                attempted: 3,
                backlog: true
            }
        );
        assert_eq!(journal.get(), expected_journal);
        assert_eq!(ordinary.get(), 1);
        assert_eq!(drain.malformed(), 1);
    }
    assert_eq!(completed.get(), 1);
    assert_eq!(drain.source().remaining(), 0);
}

#[test]
fn dispatched_noncall_end_is_atomic_malformed_before_either_callback() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let event = Event {
        event_type: event_type::FORK,
        ..Event::default()
    };
    let wire = projected_end_wire(&event, false);
    let mut drain = EventDrain::over(ScriptedRecords::records([wire], 1));
    let poll = drain.poll_dispatched_quantum(
        Some(1),
        &publish_object_descriptors(),
        |_| panic!("non-CALL END cannot leak ordinary data"),
        |_| panic!("non-CALL END cannot leak journal authority"),
    );
    assert_eq!(poll.attempted, 1);
    assert_eq!(drain.malformed(), 1);
}

#[test]
fn dispatched_end_trace_precedes_original_live_and_bounded_callback() {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    for bounded in [false, true] {
        for compact in [false, true] {
            let (proof, view, pending) = cgroup_proof_cursor_fixture();
            let mut event = proof_call(view.pid(), 101, 11, 0);
            event.event_type = event_type::CALL;
            let source = CursorScript::scripted([projected_end_wire(&event, compact)]);
            let cursor = source.cursor.clone();
            let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
            assert_eq!(proof.test_witness(pending.id()), None);
            let rows = publish_object_descriptors();
            let mut seen = 0;
            let mut journal = |record| {
                assert!(matches!(record, JournalRecord::End(_)));
                assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
                assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                seen += 1;
                ControlFlow::Continue(())
            };
            if bounded {
                assert_eq!(
                    poll_dispatched_records_to_position(
                        &mut drain,
                        8,
                        Some(2),
                        &rows,
                        |_| panic!("END has one original journal delivery"),
                        &mut journal,
                    )
                    .unwrap(),
                    (false, false)
                );
            } else {
                assert!(
                    !drain
                        .poll_dispatched_quantum(
                            Some(2),
                            &rows,
                            |_| panic!("END has one original journal delivery"),
                            &mut journal,
                        )
                        .backlog
                );
            }
            assert_eq!(seen, 1);
            assert_eq!(cursor.get(), 8);
            assert_eq!(drain.malformed(), 0);
        }
    }
}

#[test]
fn unjournaled_trace_precedes_the_original_ordinary_callback_at_live_and_q_boundaries() {
    use p11scope_ebpf_common::object_journal::JOURNAL_END_UNJOURNALED;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    for bounded in [false, true] {
        for compact in [false, true] {
            let (proof, view, pending) = cgroup_proof_cursor_fixture();
            let mut event = proof_call(view.pid(), 101, 11, 0);
            event.event_type = event_type::CALL;
            let mut wire = projected_end_wire(&event, compact);
            wire[5] |= JOURNAL_END_UNJOURNALED;
            wire[8..24].fill(0);
            let source = CursorScript::scripted([wire]);
            let cursor = source.cursor.clone();
            let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
            assert_eq!(proof.test_witness(pending.id()), None);
            let rows = publish_object_descriptors();
            let mut seen = 0;
            let mut ordinary = |record: DecodedEventRecord| {
                assert_eq!(record.base.event.event_type, event_type::CALL);
                assert!(record.object.is_none());
                assert!(record.joint_resource.is_none());
                assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
                assert_eq!(cursor.get(), if bounded { 8 } else { 0 });
                seen += 1;
                ControlFlow::Continue(())
            };
            if bounded {
                assert_eq!(
                    poll_dispatched_records_to_position(
                        &mut drain,
                        8,
                        Some(2),
                        &rows,
                        &mut ordinary,
                        |_| panic!("unjournaled return has no original journal delivery"),
                    )
                    .unwrap(),
                    (false, false)
                );
            } else {
                assert!(
                    !drain
                        .poll_dispatched_quantum(Some(2), &rows, &mut ordinary, |_| panic!(
                            "unjournaled return has no journal delivery"
                        ),)
                        .backlog
                );
            }
            assert_eq!(seen, 1);
            assert_eq!(cursor.get(), 8);
            assert_eq!(drain.malformed(), 0);
        }
    }
}

/// The reader counts every call once when it leaves the ring, whether it
/// stands there as one record or as the end of a followed one, on every way
/// to read it. The last reading says whether the end was reached.
#[test]
fn every_call_that_leaves_the_ring_is_counted_once() {
    use crate::inventory_semantics::read_to_end;
    use p11scope_ebpf_common::object_journal::JOURNAL_END_UNJOURNALED;
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    use std::time::Duration;
    let (_proof, view, _pending) = cgroup_proof_cursor_fixture();
    let call = |cookie| {
        let mut event = proof_call(view.pid(), 101, 11, 0);
        event.event_type = event_type::CALL;
        event.image.task_cookie = cookie;
        event.image.exec_id = 1;
        event
    };
    let mut other = call(41);
    other.event_type = event_type::CALL + 1;
    let mut unfollowed = projected_end_wire(&call(43), false);
    unfollowed[5] |= JOURNAL_END_UNJOURNALED;
    unfollowed[8..24].fill(0);
    let wires = vec![
        event_bytes(&call(41)),
        projected_end_wire(&call(41), true),
        event_bytes(&other),
        projected_end_wire(&call(42), false),
        unfollowed,
    ];
    let rows = publish_object_descriptors();
    let soon = || crate::clock::now() + Duration::from_secs(5);
    let drain_of = |records| EventDrain::over(ScriptedRecords::records(records, usize::MAX));
    let read = |records: Vec<Vec<u8>>, stop, until| {
        let mut drain = drain_of(records);
        let reached = read_to_end(&mut drain, Some(&rows), stop, until);
        (drain.calls_taken().get(), reached)
    };
    assert_eq!(read(wires.clone(), 5 * 8, soon()), (4, true));
    // One more was written behind the place where the read stops.
    assert!(!read(wires.clone(), 4 * 8, soon()).1);
    // A place that was taken and never written ends the read early.
    assert_eq!(read(wires.clone(), 6 * 8, soon()), (4, false));
    // A record nobody can read may have been a call.
    assert_eq!(read(vec![vec![0u8; 3]], 8, soon()), (0, false));
    // The time is over with much still in the ring.
    let many = vec![event_bytes(&call(41)); 5000];
    let late = read(many.clone(), 5000 * 8, crate::clock::now());
    assert_eq!(late, (4096, false));
    assert_eq!(read(many, 5000 * 8, soon()), (5000, true));
    // Without key histories the ring holds plain records only.
    let plain = vec![event_bytes(&call(41)), event_bytes(&other)];
    let mut drain = drain_of(plain.clone());
    assert!(read_to_end(&mut drain, None, 2 * 8, soon()));
    assert_eq!(drain.calls_taken().get(), 1);
    // The live reads, which know no end.
    let go_on = || std::ops::ControlFlow::<()>::Continue(());
    let mut drain = drain_of(wires);
    drain.poll_dispatched_records(None, &rows, |_| go_on(), |_| go_on());
    assert_eq!(drain.calls_taken().get(), 4);
    for way in 0..5 {
        let mut drain = drain_of(plain.clone());
        match way {
            0 => drop(drain.poll(None, |_| go_on())),
            1 => drop(drain.poll_records(None, |_| go_on())),
            2 => drop(drain.poll_object_records(None, &rows, |_| go_on())),
            3 => drop(poll_events_to_position(&mut drain, 16, None, |_| go_on())),
            _ => drop(poll_object_records_to_position(&mut drain, 16, None, &rows, |_| {
                go_on()
            })),
        }
        assert_eq!(drain.calls_taken().get(), 1, "{way}");
    }
}

#[test]
fn cgroup_trace_bracket_all_actual_event_routes_preserve_delivery() {
    for route in 0..6 {
        let (proof, view, pending) = cgroup_proof_cursor_fixture();
        let source = CursorScript::scripted([event_bytes(&proof_call(view.pid(), 101, 11, 0))]);
        let cursor = source.cursor.clone();
        let mut drain = EventDrain::over_domain(source, proof.test_events_domain());
        drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        let mut seen = 0;
        let mut callback = || {
            seen += 1;
            assert_eq!(
                cursor.get(),
                if route == 2 { 8 } else { 0 },
                "retain each route's existing item release boundary"
            );
            assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 101)));
            assert_eq!(proof.usage(), (1, 0), "tap only mutates charged metadata");
        };
        match route {
            0 => {
                drain.poll(Some(2), |_| {
                    callback();
                    ControlFlow::Continue(())
                });
            }
            1 => {
                drain.poll_records(Some(2), |_| {
                    callback();
                    ControlFlow::Continue(())
                });
            }
            2 => {
                poll_events_to_position(&mut drain, 8, Some(2), |_| {
                    callback();
                    ControlFlow::Continue(())
                })
                .unwrap();
            }
            3 => {
                let mut tail = OwnedRootTail::new(
                    crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
                    Instant::now() + Duration::from_secs(1),
                );
                drain.begin_root_tail(&mut tail).unwrap();
                drain
                    .poll_root_tail(&mut tail, 2, |_| {
                        callback();
                        Ok(())
                    })
                    .unwrap();
            }
            4 => {
                let descriptors = [ObjectDescriptorWire::default(); MAX_DESCRIPTORS as usize];
                drain.poll_object_records(Some(2), &descriptors, |_| {
                    callback();
                    ControlFlow::Continue(())
                });
            }
            _ => {
                let descriptors = [ObjectDescriptorWire::default(); MAX_DESCRIPTORS as usize];
                drain.poll_dispatched_records(
                    Some(2),
                    &descriptors,
                    |_| {
                        callback();
                        ControlFlow::Continue(())
                    },
                    |_| panic!("ordinary input must not reach the journal callback"),
                );
            }
        }
        assert_eq!(seen, 1);
        assert_eq!(cursor.get(), 8);
    }
}
#[test]
fn cgroup_trace_bracket_actual_discovery_routes_apply_once() {
    for route in 0..3 {
        let (proof, view, pending) = cgroup_proof_cursor_fixture();
        let mut events = EventDrain::over_domain(
            ScriptedRecords::events([proof_call(view.pid(), 101, 11, 0)], 1),
            proof.test_events_domain(),
        );
        events.attach_trace_tap(proof.test_events_tap()).unwrap();
        events.poll(None, |_| ControlFlow::Continue(()));
        let source = CursorScript::scripted([discovery_bytes(&proof_lifecycle(
            view.pid(),
            150,
            DISCOVERY_KIND_EXEC,
        ))]);
        let mut drain = DiscoveryDrain::over_domain(source, proof.test_discovery_domain());
        drain.attach_trace_tap(proof.test_discovery_tap()).unwrap();
        match route {
            0 => assert!(matches!(drain.dequeue(), Some(DiscoveryItem::Record(_)))),
            1 => {
                let mut staged = ProofSession::test_stage_once(&mut drain);
                let stamps = proof.test_clock_calls();
                assert!(matches!(staged.pop(), Some(DiscoveryItem::Record(_))));
                assert_eq!(
                    proof.test_clock_calls(),
                    stamps,
                    "FIFO replay is not a second observation"
                );
            }
            _ => {
                assert_eq!(
                    poll_discovery_to_position(&mut drain, 8, Some(1), |_| {
                        ControlFlow::Continue(())
                    })
                    .unwrap(),
                    (false, true)
                );
            }
        }
        assert_eq!(
            proof
                .test_cgroup_snapshot(pending.id())
                .unwrap()
                .contradiction,
            Some(150)
        );
        assert_eq!(proof.test_horizon(), None);
        assert!(drain.dequeue().is_none());
        assert_eq!(proof.test_horizon(), Some(200));
    }
}
#[test]
fn cgroup_trace_bracket_root_tail_error_releases_and_invalidates() {
    let (proof, view, pending) = cgroup_proof_cursor_fixture();
    let source = CursorScript::scripted([event_bytes(&proof_call(view.pid(), 101, 11, 0))]);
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
    assert_eq!(
        proof.test_problem(pending.id()),
        Some(TraceProofUnknown::LifecycleLoss)
    );
}
// Preparation only: intended insertion into leased events.rs after shared core RED.
// Every test calls retained production decoder entrypoints; pure decode cannot witness.
#[test]
fn detailed_proof_all_event_decoders_stamp_witness() {
    for route in 0..4 {
        let proof = ProofSession::test_session();
        let pending = proof.test_pending(7, 9, 10);
        let event = proof_call(7, 20, 11, 0);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::events([event], 1),
            proof.test_events_domain(),
        );
        drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        let mut seen = 0;
        match route {
            0 => {
                drain.poll(Some(2), |_| {
                    seen += 1;
                    ControlFlow::Continue(())
                });
            }
            1 => {
                drain.poll_records(Some(2), |_| {
                    seen += 1;
                    ControlFlow::Continue(())
                });
            }
            2 => {
                poll_events_to_position(&mut drain, 8, Some(2), |_| {
                    seen += 1;
                    ControlFlow::Continue(())
                })
                .unwrap();
            }
            _ => {
                let mut tail = OwnedRootTail::new(
                    crate::run::OriginalRootExit::test_reaped(proof.test_events_domain()),
                    Instant::now() + Duration::from_secs(1),
                );
                drain.begin_root_tail(&mut tail).unwrap();
                drain
                    .poll_root_tail(&mut tail, 2, |_| {
                        seen += 1;
                        Ok(())
                    })
                    .unwrap();
            }
        }
        assert_eq!(seen, 1);
        assert_eq!(proof.test_witness(pending.id()), Some((11, 0, 20)));
    }
}
