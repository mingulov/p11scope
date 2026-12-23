
// A drift back to the strict 368-byte decoder loses the first call;
// accepting only a valid prefix of the 608-byte envelope admits slot 99.
fn check_ordinary_object_transport_route(route: u8) {
    let good = ordinary_object_transport_record(12);
    let mut malformed_tail = ordinary_object_transport_record(99);
    malformed_tail[368] = 2; // unsupported tail version
    let ordinary = event_bytes(&Event {
        event_type: event_type::CALL,
        slot: 13,
        rv: 7,
        duration_ns: 91,
        ..Default::default()
    });
    let domain = EventsDomain::test_standin(811);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::records([good, malformed_tail, ordinary], 3),
        domain.clone(),
    );
    let command = if route.is_multiple_of(2) {
        "profile"
    } else {
        "trace"
    };
    let policy = crate::attach::CapturePolicy::from_cli(command, false, false).unwrap();
    drain.object_transport = crate::attach::object_transport_rows_with(policy, None, || {
        Ok(Arc::new(
            p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        ))
    })
    .unwrap();
    let mut seen = Vec::new();
    let mut observe = |event: Event| {
        seen.push((event.slot, event.rv, event.duration_ns));
        ControlFlow::Continue(())
    };
    match route {
        0 => assert!(!drain.poll(Some(4), &mut observe)),
        1 => assert!(!drain.poll_records(Some(4), |record| observe(record.event))),
        2 => assert_eq!(
            poll_events_to_position(&mut drain, 24, Some(4), &mut observe).unwrap(),
            (false, false)
        ),
        3 => assert_eq!(
            poll_records_to_position(&mut drain, 24, Some(4), |record| observe(record.event))
                .unwrap(),
            (false, false)
        ),
        4 => {
            let mut tail = OwnedRootTail::new(
                crate::run::OriginalRootExit::test_reaped(domain),
                Instant::now() + Duration::from_secs(1),
            );
            drain.begin_root_tail(&mut tail).unwrap();
            assert_eq!(
                drain
                    .poll_root_tail(&mut tail, 4, |event| {
                        let _ = observe(event);
                        Ok(())
                    })
                    .unwrap(),
                RootTailProgress::Reached
            );
            tail.complete().unwrap();
        }
        _ => unreachable!(),
    }
    assert_eq!(seen, [(12, 7, 91), (13, 7, 91)], "route {route}");
    assert_eq!(drain.malformed(), 1, "route {route}");
    assert_eq!(drain.take_malformed_delta(), 1);
    assert_eq!(drain.take_malformed_delta(), 0);
    assert_eq!(drain.source.consumer(), 24);
}

#[test]
fn ordinary_object_transport_live_poll_preserves_call() {
    check_ordinary_object_transport_route(0);
}

#[test]
fn ordinary_object_transport_record_poll_preserves_call() {
    check_ordinary_object_transport_route(1);
}

#[test]
fn ordinary_object_transport_terminal_poll_preserves_call() {
    check_ordinary_object_transport_route(2);
}

#[test]
fn ordinary_object_transport_terminal_record_poll_preserves_call() {
    check_ordinary_object_transport_route(3);
}

#[test]
fn ordinary_object_transport_root_tail_preserves_call() {
    check_ordinary_object_transport_route(4);
}

#[test]
fn ordinary_object_transport_without_capability_stays_strict() {
    let extended = ordinary_object_transport_record(12);
    let ordinary = event_bytes(&Event {
        slot: 13,
        ..Default::default()
    });
    let mut drain = EventDrain::over(ScriptedRecords::records([extended, ordinary], 2));
    let mut slots = Vec::new();
    assert!(!drain.poll(Some(3), |event| {
        slots.push(event.slot);
        ControlFlow::Continue(())
    }));
    assert_eq!(slots, [13]);
    assert_eq!(drain.malformed(), 1);
}

#[test]
fn poll_records_to_position_delivers_whole_records_to_q() {
    use p11scope_ebpf_common::{InstanceContinuity, InstanceStamp};
    let record = |slot: u32, entry_ip: u64| EventRecord {
        event: Event {
            slot,
            ..Default::default()
        },
        continuity: InstanceContinuity {
            entry_ip,
            entry_stamp: InstanceStamp {
                epoch: 9,
                ..Default::default()
            },
            return_stamp: InstanceStamp::default(),
        },
    };
    let bytes = [record(3, 0x1111), record(4, 0x2222)]
        .into_iter()
        .map(|record| record_bytes(&record));
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(bytes, 8), 7);
    // The Q stop stands after both records (8 bytes each in the
    // scripted positions); a quantum of one drains in two calls.
    let mut seen = Vec::new();
    let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(1), |record| {
        seen.push((record.event.slot, record.continuity.entry_ip));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!((post_q, backlog), (false, true));
    let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(8), |record| {
        seen.push((record.event.slot, record.continuity.entry_ip));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!((post_q, backlog), (false, false));
    assert_eq!(seen, vec![(3, 0x1111), (4, 0x2222)]);
    // A third record past Q is the post-Q signature at Reached:
    // reported, never silently consumed.
    let bytes = [record(3, 0x1111), record(4, 0x2222), record(5, 0x3333)]
        .into_iter()
        .map(|record| record_bytes(&record));
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records(bytes, 8), 7);
    let mut seen = 0;
    let (post_q, backlog) = poll_records_to_position(&mut drain, 16, Some(8), |_| {
        seen += 1;
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!((post_q, backlog), (true, false));
    assert_eq!(seen, 2);
    // Malformed bytes count without yielding a record.
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records([vec![7u8; 3]], 8), 7);
    let (post_q, backlog) =
        poll_records_to_position(&mut drain, 8, Some(8), |_| ControlFlow::Continue(())).unwrap();
    assert_eq!((post_q, backlog), (false, false));
    assert_eq!(drain.malformed(), 1);
}

#[test]
fn pending_bytes_is_producer_minus_consumer() {
    let positions = |producer: usize, consumer: usize| aya::maps::ring_buf::RingBufPositions {
        producer,
        consumer,
        capacity: 65_536,
    };
    assert_eq!(discovery_pending_bytes(positions(100, 100)), 0);
    assert_eq!(discovery_pending_bytes(positions(1_000, 100)), 900);
    assert_eq!(discovery_pending_bytes(positions(100, 1_000)), 0);
}

#[test]
fn domain_boundary_retention_survives_session_and_temporary_drains() {
    const TEST: &str =
        "events::tests::domain_boundary_retention_survives_session_and_temporary_drains";
    if !crate::test_support::isolation::enter(TEST, "events-retention") {
        return;
    }
    // A real owned file descriptor tests lifetime only, NOT BPF map identity.
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let (owner, mut peer) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let domain = EventsDomain::test_with_fd(7, owner.into());
    let weak = Arc::downgrade(&domain.0);
    let tracker = crate::process::Tracker::for_producer(domain.clone(), 16);
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let state = crate::semantics::State::for_capture(
        &plan,
        crate::attach::CapturePolicy::Allowlisted,
        domain.clone(),
    );
    for _ in 0..2 {
        let drain = EventDrain::over_domain(ScriptedRecords::events([], 0), domain.clone());
        assert_eq!(drain.domain_id(), 7);
        assert!(Arc::ptr_eq(&domain.0, &drain.domain.as_ref().unwrap().0));
    }
    drop(domain);
    assert!(weak.upgrade().is_some());
    drop(tracker);
    assert!(
        weak.upgrade().is_some(),
        "State retains the map after Tracker and Session"
    );
    let written = peer.write(&[1]);
    assert!(written.is_ok(), "retained socket write: {written:?}");
    drop(state);
    assert!(weak.upgrade().is_none());
    // Closing the last descriptor is visible at its actual peer.
    let result = peer.read(&mut [0; 1]);
    assert!(
        matches!(result, Ok(0))
            || result.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
    );

    let domain = EventsDomain::test_standin(8);
    let weak = Arc::downgrade(&domain.0);
    let tracker = crate::process::Tracker::for_producer(domain.clone(), 16);
    drop(domain);
    assert!(
        weak.upgrade().is_some(),
        "Tracker independently retains the map"
    );
    drop(tracker);
    assert!(weak.upgrade().is_none());
}

#[test]
fn domain_boundary_decoder_accepts_only_event368_and_affiliations_zero_one() {
    for tag in [0, 1, 2, u64::MAX] {
        let event = Event {
            root_affiliation: tag,
            ..sample_event()
        };
        let bytes = event_bytes(&event);
        assert_eq!(bytes.len(), 368);
        assert_eq!(decode(&bytes).is_some(), tag <= 1);
        assert!(decode(&bytes[..360]).is_none());
    }
}

fn sample_event() -> Event {
    Event {
        ts_ns: 1,
        duration_ns: 2,
        pid_tgid: 3,
        cgroup_id: 4,
        session: 5,
        mechanism: 6,
        rv: 7,
        p0: 0,
        p1: 0,
        p2: 0,
        slot: 8,
        user_type: 10,
        shape: 0,
        attr_types: [0; 8],
        attr_count: 0,
        attr_total: 0,
        attr_bools: 0,
        attr_bools_seen: 0,
        ..Event::default()
    }
}

fn to_bytes(ev: &Event) -> Vec<u8> {
    event_bytes(ev)
}

fn counting_poll<S: RecordSource>(
    drain: &mut EventDrain<S>,
    quantum: Option<usize>,
) -> (usize, bool) {
    let mut seen = 0;
    let backlog = drain.poll(quantum, |_| {
        seen += 1;
        ControlFlow::Continue(())
    });
    (seen, backlog)
}

/// A scripted ring with an explicit consumer cursor shared by ordinary
/// and bounded reads: ordinary polls advance it, the root fence
/// snapshots it, and the terminal poll observes it — exactly the
/// one-cursor sequence the retained production consumer must keep.
struct CursorScript {
    positions_reads: std::cell::Cell<usize>,
    cursor: std::rc::Rc<std::cell::Cell<usize>>,
    producer: usize,
    capacity: usize,
    queue: std::collections::VecDeque<Vec<u8>>,
}

struct CursorItem {
    bytes: Vec<u8>,
    cursor: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Deref for CursorItem {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for CursorItem {
    fn drop(&mut self) {
        self.cursor.set(self.cursor.get().wrapping_add(8));
    }
}

impl CursorScript {
    fn scripted(records: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let queue: std::collections::VecDeque<_> = records.into_iter().collect();
        Self {
            positions_reads: std::cell::Cell::new(0),
            cursor: std::rc::Rc::new(std::cell::Cell::new(0)),
            producer: queue.len() * 8,
            capacity: 4096,
            queue,
        }
    }
}

impl RecordSource for CursorScript {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        if self.cursor.get() == self.producer {
            return None;
        }
        let bytes = self.queue.pop_front()?;
        Some(CursorItem {
            bytes,
            cursor: self.cursor.clone(),
        })
    }
}

impl BoundedRecordSource for CursorScript {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        self.positions_reads.set(self.positions_reads.get() + 1);
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.cursor.get(),
            producer: self.producer,
            capacity: self.capacity,
        }
    }
    fn consumer(&self) -> usize {
        self.cursor.get()
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        if self.cursor.get() == stop {
            return Ok(BoundedRecord::Reached);
        }
        match self.queue.pop_front() {
            Some(bytes) => Ok(BoundedRecord::Item(CursorItem {
                bytes,
                cursor: self.cursor.clone(),
            })),
            None => Ok(BoundedRecord::Pending),
        }
    }
}

#[test]
fn pid_continuity_raw_cursor_observes_startup_lazy_metrics_once() {
    use crate::attach::{DiscoveryStage, PidLifecycleTap, ensure_pid_discovery_consumer_with};
    use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
    for route in 0..3 {
        let domain = DiscoveryDomain::test_standin(701);
        let tap = PidLifecycleTap::test_for(7, domain.clone());
        let mut exec = proof_lifecycle(7, 100, DISCOVERY_KIND_EXEC);
        exec.case_id = DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
        let mut consumer = None;
        let create = || {
            Ok(DiscoveryDrain::over_domain(
                CursorScript::scripted([discovery_bytes(&exec)]),
                domain,
            ))
        };
        assert!(ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), create).unwrap());
        let drain = consumer.as_mut().unwrap();
        assert!(
            drain.trace_tap.is_none(),
            "metrics and startup do not require trace proof"
        );
        let mut stage = DiscoveryStage::default();
        let item = if route == 1 {
            let item = drain.dequeue_with_clock(|| Some(200)).unwrap();
            assert_eq!(
                tap.test_facts().unwrap().observation_serial,
                1,
                "first raw dequeue must observe before direct delivery"
            );
            item
        } else {
            let outcome = stage.stage(1, DiscoveryStage::CAPACITY, || {
                let item = drain.dequeue_with_clock(|| Some(200));
                assert_eq!(
                    tap.test_facts().unwrap().observation_serial,
                    1,
                    "first raw dequeue must observe before startup or lazy staging"
                );
                item
            });
            assert_eq!(outcome.staged, 1);
            stage.pop().unwrap()
        };
        let first = tap.test_facts().unwrap();
        assert_eq!(first.latest_exec.unwrap().hook_ts_ns, 100);
        let held = item;
        assert!(matches!(held, DiscoveryItem::Record(_)));
        assert_eq!(
            tap.test_facts().unwrap(),
            first,
            "staged and held replay cannot acquire another observation key"
        );
        assert!(
            !ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || panic!(
                "reuse the original cursor"
            ))
            .unwrap()
        );
    }
}

fn pid_lifecycle_record(ts: u64, class: u8) -> DiscoveryRecord {
    let mut record = proof_lifecycle(7, ts, DISCOVERY_KIND_EXEC);
    record.case_id = class;
    record
}

fn pid_cursor(
    records: impl IntoIterator<Item = Vec<u8>>,
) -> (DiscoveryDrain<CursorScript>, crate::attach::PidLifecycleTap) {
    let domain = DiscoveryDomain::test_standin(702);
    let tap = crate::attach::PidLifecycleTap::test_for(7, domain.clone());
    let mut drain = DiscoveryDrain::over_domain(CursorScript::scripted(records), domain);
    drain.attach_pid_lifecycle_tap(tap.clone()).unwrap();
    (drain, tap)
}

#[test]
fn pid_continuity_frontier_requires_genuine_empty_cursor() {
    use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME;
    let (mut drain, tap) = pid_cursor([]);
    assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
    let empty = tap.test_facts().unwrap().empty.unwrap();
    assert_eq!(
        (
            empty.read_started_ns,
            empty.producer_position,
            empty.observation_serial
        ),
        (200, 0, 0)
    );
    drain.source.producer = 8;
    assert_eq!(
        discovery_drain_positions(&drain).producer,
        8,
        "a saved empty never conceals a later producer advance"
    );
    assert!(drain.dequeue_with_clock(|| Some(210)).is_none());
    assert!(
        tap.test_facts().unwrap().empty.is_none(),
        "BUSY is not a genuine empty"
    );
    let (mut drain, tap) = pid_cursor([
        discovery_bytes(&pid_lifecycle_record(100, SAME)),
        discovery_bytes(&pid_lifecycle_record(101, SAME)),
    ]);
    let mut staged = crate::attach::DiscoveryStage::default();
    assert_eq!(
        staged
            .stage(1, 1, || drain.dequeue_with_clock(|| Some(200)))
            .staged,
        1
    );
    assert!(
        tap.test_facts().unwrap().empty.is_none(),
        "quantum exhaustion cannot create an empty frontier"
    );
    let before = tap.test_facts().unwrap();
    assert!(
        staged
            .stage(10, 1, || panic!("capacity stop must not read the ring"))
            .capacity_blocked
    );
    assert_eq!(tap.test_facts().unwrap(), before);
    assert!(discovery_head_pending(&drain));
    staged.pop();
    assert_eq!(
        staged
            .stage(1, 1, || drain.dequeue_with_clock(|| Some(210)))
            .staged,
        1
    );
    assert!(tap.test_facts().unwrap().empty.is_none());
    assert!(drain.dequeue_with_clock(|| Some(220)).is_none());
    let empty = tap.test_facts().unwrap().empty.unwrap();
    assert_eq!(
        (
            empty.read_started_ns,
            empty.producer_position,
            empty.observation_serial
        ),
        (220, 16, 2)
    );
    for second in [0, 99, 100] {
        let (mut drain, tap) = pid_cursor([
            discovery_bytes(&pid_lifecycle_record(100, SAME)),
            discovery_bytes(&pid_lifecycle_record(second, SAME)),
        ]);
        assert!(drain.dequeue_with_clock(|| Some(200)).is_some());
        assert!(drain.dequeue_with_clock(|| Some(210)).is_some());
        let facts = tap.test_facts().unwrap();
        assert_eq!(facts.observation_serial, 2);
        assert_eq!(facts.fault_serial, 1);
        assert!(
            facts.latest_exec.is_none(),
            "zero, backward and equal lifecycle times refuse an ambiguous key"
        );
    }
    for clock in [None, Some(0), Some(199)] {
        let (mut drain, tap) = pid_cursor([]);
        assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
        assert!(drain.dequeue_with_clock(|| clock).is_none());
        assert!(tap.test_facts().unwrap().empty.is_none());
        assert_eq!(tap.test_facts().unwrap().fault_serial, 1);
    }
}

/// A program that ends at once: its exec and its exit are read together.
#[test]
fn an_exit_does_not_take_back_that_an_exec_was_recorded() {
    let exec = p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
    let exit = proof_lifecycle(7, 120, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
    let (mut drain, tap) = pid_cursor([
        discovery_bytes(&pid_lifecycle_record(100, exec)),
        discovery_bytes(&exit),
    ]);
    assert_eq!(tap.test_facts().unwrap().exec_recorded(), Some(false));
    for now in [200, 210] {
        drain.dequeue_with_clock(|| Some(now)).unwrap();
    }
    let facts = tap.test_facts().unwrap();
    assert!(facts.latest_exec.is_none());
    assert_eq!(facts.exec_recorded(), Some(true));
    // After a fault nobody knows, unless a record says so.
    let (mut drain, tap) = pid_cursor([vec![0]]);
    drain.dequeue_with_clock(|| Some(200));
    assert_eq!(tap.test_facts().unwrap().exec_recorded(), None);
}

#[test]
fn pid_continuity_preserves_breaks_and_transport_faults() {
    use crate::attach::{
        PidContinuityRefusal, PidLifecycleTap, ensure_pid_discovery_consumer_with,
    };
    use p11scope_ebpf_common::{
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME, DISCOVERY_EXEC_TASK_REPLACED as REPLACED,
        DISCOVERY_EXEC_UNKNOWN as UNKNOWN,
    };
    let exit = proof_lifecycle(7, 120, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
    let (mut drain, tap) = pid_cursor([
        discovery_bytes(&pid_lifecycle_record(100, REPLACED)),
        discovery_bytes(&pid_lifecycle_record(110, UNKNOWN)),
        discovery_bytes(&exit),
        discovery_bytes(&pid_lifecycle_record(130, SAME)),
        discovery_bytes(&pid_lifecycle_record(140, SAME)),
        vec![0],
    ]);
    let mut held = None;
    for index in 0..5 {
        let item = drain.dequeue_with_clock(|| Some(200 + index)).unwrap();
        if index == 3 {
            held = Some(item);
        }
    }
    let latest = tap.test_facts().unwrap();
    assert_eq!(latest.greatest_break_ns, Some(120));
    let latest_exec = latest.latest_exec.unwrap();
    assert_eq!(
        (latest_exec.hook_ts_ns, latest_exec.observation_serial),
        (140, 5)
    );
    let Some(DiscoveryItem::Record(old)) = held else {
        panic!("held EXEC");
    };
    assert_eq!(old.hook_ts_ns, 130);
    assert_ne!(
        old.hook_ts_ns, latest_exec.hook_ts_ns,
        "held replay cannot borrow the newer EXEC key"
    );
    assert_eq!(tap.test_facts().unwrap(), latest);
    assert!(matches!(
        drain.dequeue_with_clock(|| Some(210)),
        Some(DiscoveryItem::Malformed)
    ));
    let failed = tap.test_facts().unwrap();
    assert_eq!((failed.observation_serial, failed.fault_serial), (6, 1));
    assert!(failed.latest_exec.is_none());
    assert_eq!(failed.greatest_break_ns, Some(120));
    assert!(drain.dequeue_with_clock(|| Some(220)).is_none());
    assert_eq!(
        tap.test_facts().unwrap().fault_serial,
        1,
        "a later empty never erases the transport fault"
    );
    let domain = DiscoveryDomain::test_standin(703);
    let tap = PidLifecycleTap::test_for(7, domain.clone());
    let mut consumer: Option<DiscoveryDrain<CursorScript>> = None;
    assert!(
        ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Err(anyhow::anyhow!(
            "consumer construction failed"
        )))
        .is_err()
    );
    assert_eq!(tap.test_facts().unwrap().fault_serial, 1);
    assert!(consumer.is_none());
    assert!(
        ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Ok(
            DiscoveryDrain::over_domain(
                CursorScript::scripted([]),
                DiscoveryDomain::test_standin(703)
            )
        ))
        .is_err(),
        "the same map number cannot replace the retained allocation"
    );
    assert_eq!(tap.test_facts().unwrap().fault_serial, 2);
    assert!(consumer.is_none());
    assert!(
        ensure_pid_discovery_consumer_with(&mut consumer, Some(&tap), || Ok(
            DiscoveryDrain::over_domain(CursorScript::scripted([]), domain.clone())
        ))
        .unwrap()
    );
    assert!(
        consumer
            .as_mut()
            .unwrap()
            .dequeue_with_clock(|| Some(300))
            .is_none()
    );
    let before = tap.test_facts().unwrap().fault_serial;
    let replacement = PidLifecycleTap::test_for(7, domain);
    assert_eq!(
        consumer
            .as_mut()
            .unwrap()
            .attach_pid_lifecycle_tap(replacement),
        Err(PidContinuityRefusal::Domain)
    );
    assert_eq!(tap.test_facts().unwrap().fault_serial, before + 1);
    assert!(tap.test_facts().unwrap().empty.is_none());
    let (mut drain, tap) = pid_cursor([
        discovery_bytes(&pid_lifecycle_record(150, SAME)),
        discovery_bytes(&pid_lifecycle_record(145, REPLACED)),
        discovery_bytes(&pid_lifecycle_record(160, SAME)),
    ]);
    for now in [200, 210, 220] {
        drain.dequeue_with_clock(|| Some(now));
    }
    assert_eq!(tap.test_facts().unwrap().greatest_break_ns, Some(145));
    assert_eq!(
        tap.test_facts().unwrap().fault_serial,
        1,
        "an out-of-order breaking record is retained and faults continuity"
    );
}

#[test]
fn pid_continuity_terminal_bypass_is_irreversible() {
    use crate::attach::{
        DiscoveryStage, PidContinuityRefusal, collect_staged_discovery_to_position,
    };
    use p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE as SAME;
    for route in 0..7 {
        let records = match route {
            3 | 4 => vec![discovery_bytes(&pid_lifecycle_record(100, SAME))],
            5 => vec![vec![0]],
            _ => vec![],
        };
        let (mut drain, tap) = pid_cursor([]);
        assert!(drain.dequeue_with_clock(|| Some(200)).is_none());
        assert!(tap.test_facts().unwrap().empty.is_some());
        drain.source.producer = records.len() * 8;
        drain.source.queue.extend(records);
        if route == 2 {
            drain.source.producer = 8;
        } // BUSY below the terminal stop
        let mut count = 0;
        let mut malformed = 0;
        let result = match route {
            0 => poll_discovery_to_position(&mut drain, 0, Some(0), |_| panic!("zero quantum")),
            1 => poll_discovery_to_position(&mut drain, 0, Some(1), |_| panic!("Reached")),
            2 => poll_discovery_to_position(&mut drain, 8, Some(1), |_| panic!("BUSY")),
            3 | 5 => poll_discovery_to_position(&mut drain, 8, Some(2), |item| {
                match item {
                    DiscoveryItem::Record(_) => count += 1,
                    DiscoveryItem::Malformed => malformed += 1,
                }
                ControlFlow::Continue(())
            }),
            4 => poll_discovery_to_position(&mut drain, 8, Some(1), |_| {
                count += 1;
                ControlFlow::Break(())
            }),
            _ => {
                let mut staged = DiscoveryStage::default();
                staged.stage(1, 1, || {
                    Some(DiscoveryItem::Record(pid_lifecycle_record(100, SAME)))
                });
                let (records, bad, post, backlog) =
                    collect_staged_discovery_to_position(&mut staged, &mut drain, 0, 1).unwrap();
                count = records.len();
                malformed = bad;
                assert!(staged.len() == 0 && !post && backlog);
                Ok((post, backlog))
            }
        };
        if route == 2 {
            assert!(result.is_err());
            drain.source.producer = 0;
        } else {
            assert!(result.is_ok());
        }
        assert_eq!(count, usize::from(matches!(route, 3 | 4 | 6)));
        assert_eq!(malformed, u64::from(route == 5));
        assert_eq!(
            tap.test_facts(),
            Err(PidContinuityRefusal::Terminal),
            "every terminal route invalidates before returning"
        );
        assert!(drain.dequeue_with_clock(|| Some(300)).is_none());
        assert_eq!(
            tap.test_facts(),
            Err(PidContinuityRefusal::Terminal),
            "ordinary reads cannot restore terminal authority"
        );
    }
}

/// M1 (C4 review): a reserved-but-uncommitted head makes the dequeue
/// return nothing while a committed exec record waits behind it. That
/// empty read is not a drain; only `consumer == producer` is.
#[test]
fn an_empty_read_behind_a_busy_head_is_not_a_drained_ring() {
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;

    let mut empty = DiscoveryDrain::over(CursorScript::scripted([]));
    assert!(empty.dequeue().is_none());
    assert!(!discovery_head_pending(&empty), "an empty ring is drained");

    // One record reserved at the head (producer advanced), not committed.
    let mut busy = CursorScript::scripted([]);
    busy.producer = 8;
    let mut busy = DiscoveryDrain::over(busy);
    assert!(busy.dequeue().is_none(), "the busy head reads as empty");
    assert!(discovery_head_pending(&busy), "but the ring is not drained");

    let mut consumed = DiscoveryDrain::over(CursorScript::scripted([discovery_bytes(&exit)]));
    assert!(matches!(consumed.dequeue(), Some(DiscoveryItem::Record(_))));
    assert!(consumed.dequeue().is_none());
    assert!(
        !discovery_head_pending(&consumed),
        "consumed to the producer"
    );
}

/// E04 correctness gate: one retained consumer serves two quanta; a
/// malformed record in quantum 1 plus valid records in quantum 2 is
/// counted exactly once — per-poll deltas, never re-summed totals.
#[test]
fn persistent_consumer_counts_malformed_then_valid_quanta_exactly_once() {
    let records = vec![
        vec![0u8; 3],
        to_bytes(&sample_event()),
        to_bytes(&sample_event()),
        to_bytes(&sample_event()),
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(records, 4));

    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (1, true));
    assert_eq!(drain.take_malformed_delta(), 1);

    // A quantum stop reports backlog even when it took the last
    // record; only a read that finds the ring empty reports none.
    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (2, true));
    assert_eq!(drain.take_malformed_delta(), 0);

    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (0, false));
    assert_eq!(drain.take_malformed_delta(), 0);

    assert_eq!(drain.malformed(), 1);
}

/// Deltas checkpoint: polls with no malformed records report zero
/// without disturbing the cumulative total a later poll still deltas.
#[test]
fn per_poll_malformed_deltas_never_recount_or_lose() {
    let records = vec![
        vec![0u8; 3],
        to_bytes(&sample_event()),
        vec![0u8; 5],
        vec![0u8; 7],
    ];
    let mut drain = EventDrain::over(ScriptedRecords::records(records, 4));

    let (seen, _) = counting_poll(&mut drain, Some(1));
    assert_eq!(seen, 0);
    assert_eq!(drain.take_malformed_delta(), 1);

    let (seen, _) = counting_poll(&mut drain, Some(1));
    assert_eq!(seen, 1);
    assert_eq!(drain.take_malformed_delta(), 0);

    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (0, true));
    assert_eq!(drain.take_malformed_delta(), 2);

    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (0, false));
    assert_eq!(drain.take_malformed_delta(), 0);

    assert_eq!(drain.malformed(), 3);
}

/// The terminal poll keeps the explicit bound on the retained drain:
/// one record past it is backlog (truncation), not a re-poll, and the
/// delta still accounts the quantum exactly.
#[test]
fn terminal_poll_reports_backlog_past_the_explicit_bound_on_one_drain() {
    let events = (0..=TERMINAL_DRAIN_BOUND).map(|_| sample_event());
    let mut drain = EventDrain::over(ScriptedRecords::events(events, TERMINAL_DRAIN_BOUND));

    let (seen, backlog) = counting_poll(&mut drain, poll_quantum(true));

    assert_eq!(seen, TERMINAL_DRAIN_BOUND);
    assert!(backlog, "backlog past the terminal bound is truncation");
    assert_eq!(drain.source().remaining(), 1);
    assert_eq!(drain.take_malformed_delta(), 0);
    assert_eq!(drain.malformed(), 0);
}

/// One consumer cursor spans the ordinary, root-tail and terminal
/// phases: ordinary polls advance it, the tail snapshots the advanced
/// cursor and reduces to its boundary (counting its malformed record
/// in the delta), and the terminal poll finds the ring empty.
#[test]
fn one_consumer_cursor_spans_ordinary_root_tail_and_terminal_polls() {
    let domain = EventsDomain::test_standin(201);
    let mut drain = EventDrain::over_domain(
        CursorScript::scripted([
            to_bytes(&sample_event()),
            to_bytes(&sample_event()),
            vec![0u8; 3],
            to_bytes(&sample_event()),
        ]),
        domain.clone(),
    );

    let (seen, backlog) = counting_poll(&mut drain, Some(2));
    assert_eq!((seen, backlog), (2, true));
    assert_eq!(drain.take_malformed_delta(), 0);
    assert_eq!(drain.source.consumer(), 16);

    let mut tail = OwnedRootTail::new(
        crate::run::OriginalRootExit::test_reaped(domain),
        std::time::Instant::now() + std::time::Duration::from_secs(1),
    );
    drain.begin_root_tail(&mut tail).unwrap();
    let mut reduced = 0;
    assert_eq!(
        drain
            .poll_root_tail(&mut tail, LIVE_POLL_QUANTUM, |_| {
                reduced += 1;
                Ok(())
            })
            .unwrap(),
        RootTailProgress::Reached
    );
    assert_eq!(reduced, 1);
    assert_eq!(drain.take_malformed_delta(), 1);
    assert!(tail.complete().is_ok());

    let (seen, backlog) = counting_poll(&mut drain, poll_quantum(true));
    assert_eq!((seen, backlog), (0, false));
    assert_eq!(drain.take_malformed_delta(), 0);
    assert_eq!(drain.malformed(), 1);
}

#[test]
fn detached_ring_is_polled_with_the_explicit_terminal_bound() {
    assert_eq!(poll_quantum(false), Some(LIVE_POLL_QUANTUM));
    assert_eq!(poll_quantum(true), Some(TERMINAL_DRAIN_BOUND));
}
