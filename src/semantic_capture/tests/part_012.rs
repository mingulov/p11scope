
#[test]
fn first_failed_quantum_audit_latches_the_failing_audit_only() {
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
    // Healthy first: nothing latches.
    io.semantic_call("C_SignInit", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert!(
        capture.first_failed_quantum_audit_for_test().is_none(),
        "a healthy quantum must not latch a failure audit"
    );
    // Failed quantum: the latch fires with the failing audit.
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
    capture.tick_collected_with(&mut io, &mut failed).unwrap();
    let audit = capture
        .first_failed_quantum_audit_for_test()
        .expect("a failed quantum latches its audit");
    assert_eq!(audit.discarded_delta, 1);
    assert_eq!(audit.malformed_delta, 0);
    assert!(!audit.counter_error);
    assert!(audit.fault_error.is_none());
    // Recovery: a later healthy quantum must not overwrite the latch.
    io.semantic_call("C_Sign", 0, 1);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    capture.tick_collected_with(&mut io, &mut healed).unwrap();
    let audit = capture
        .first_failed_quantum_audit_for_test()
        .expect("the first failure sticks");
    assert_eq!(
        audit.discarded_delta, 1,
        "later healthy quanta must not overwrite the first failure"
    );
}

#[test]
fn collected_bounded_loss_sheds_scoped_without_fault_raise_then_recovers() {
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
    assert_eq!(io.raises, 0, "a healthy quantum raises nothing");
    // Failed quantum: one genuine call behind one discarded reservation.
    // The bounded loss sheds scoped (this tick only) WITHOUT a global
    // fault raise: short-lived churn must not void every joint domain.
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
    assert_eq!(
        io.raises, 0,
        "a bounded per-quantum loss must not raise the global fault"
    );
    assert!(
        !capture.coverage.image_failed,
        "a bounded per-quantum loss must not latch coverage"
    );
    // Recovery: the next healthy quantum audits, re-scans, and joins.
    // Its call carries the unchanged era: a bounded loss raises nothing,
    // so production post-loss records keep era 0 (BPF stamps the live cell).
    io.semantic_call("C_Sign", 0, 0);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let recovered = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert_eq!(recovered.calls().count(), 1);
    assert!(
        matches!(recovered.calls().next().unwrap().route(), Route::Joined(_)),
        "the post-loss quantum joins against a fresh observation"
    );
    assert_eq!(io.raises, 0, "recovery raises nothing either");
}

#[test]
fn collected_permanent_failure_still_raises_fault() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// A producer-protocol violation: the reader counter is saturated,
    /// so no lost-history bound can be established from this audit.
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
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
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert_eq!(io.raises, 0, "a healthy quantum raises nothing");
    // Unbounded failure: no lost-history bound is provable, so the
    // permanent path still raises the global fault and latches.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        SaturatedRecords {
            queue: records.into(),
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
    assert!(
        capture.coverage.image_failed,
        "an unbounded failure latches coverage permanently"
    );
    assert!(
        io.raises >= 1,
        "an unbounded failure still raises the global fault"
    );
}

#[test]
fn collected_counter_error_stays_a_permanent_coverage_failure() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// A producer-protocol violation: the reader counter is saturated,
    /// so no lost-history bound can be established from this audit.
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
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
    // Failed quantum: one genuine call behind a saturated counter.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        SaturatedRecords {
            queue: records.into(),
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
    assert!(
        capture.coverage.image_failed,
        "an unprovable counter must latch coverage: a producer-protocol \
         violation must not clear after one tick"
    );
    // No recovery: the next healthy quantum still sheds, exactly as
    // under permanent coverage failure.
    io.semantic_call("C_Sign", 0, 1);
    let (mut healed, _, _) = retained_joint_quantum(&mut io);
    let refused = capture.tick_collected_with(&mut io, &mut healed).unwrap();
    assert_eq!(refused.calls().count(), 1);
    assert_eq!(
        refused.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault),
        "the post-loss quantum must not join once the counter error latched coverage"
    );
}

#[test]
fn collected_fault_read_error_stays_a_permanent_coverage_failure() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::FaultReadError;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// The fault cell reads once (the drain bracket opens at era 0),
    /// then fails: fault eras are unprovable from here on.
    struct FailingFault {
        reads: Cell<u32>,
        error: FaultReadError,
    }
    impl crate::semantics_objects::journal::FaultEpoch for FailingFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads == 0 { Ok(0) } else { Err(self.error) }
        }
    }
    struct QueueRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for QueueRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
    }
    for error in [FaultReadError::Unreadable, FaultReadError::Saturated] {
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
                .all(|call| matches!(call.route(), Route::Joined(_))),
            "{error:?}: the prime joins"
        );
        assert_eq!(io.raises, 0, "{error:?}: a healthy quantum raises nothing");
        // Failed quantum: one genuine call behind a fault-cell read
        // error. Fault eras are unprovable, so the permanent path
        // still raises the global fault and latches.
        io.semantic_call("C_Sign", 0, 0);
        let records: Vec<_> = io
            .records
            .drain(..)
            .map(|record| record_bytes(&record.base))
            .collect();
        let events = EventsDomain::test_standin(0xef01);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let mut drain = EventDrain::over_domain(
            QueueRecords {
                queue: records.into(),
            },
            events,
        );
        let pool = SemanticResourcePool::default();
        let fault = FailingFault {
            reads: Cell::new(0),
            error,
        };
        let mut failed = RawJointQuantum::collect(
            &mut drain,
            &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
            4_096,
            &fault,
            &producers,
            |bytes| pool.reserve(bytes),
        )
        .unwrap();
        assert_eq!(
            failed.collection_audit_for_test().fault_error,
            Some(error),
            "{error:?}: the audit records the fault read error"
        );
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
        assert!(
            capture.coverage.image_failed,
            "{error:?}: an unreadable fault cell must latch coverage permanently"
        );
        assert!(
            io.raises >= 1,
            "{error:?}: an unreadable fault cell still raises the global fault"
        );
        // No recovery: the next healthy quantum still sheds, exactly as
        // under permanent coverage failure.
        io.semantic_call("C_Sign", 0, 1);
        let (mut healed, _, _) = retained_joint_quantum(&mut io);
        let refused = capture.tick_collected_with(&mut io, &mut healed).unwrap();
        assert_eq!(refused.calls().count(), 1);
        assert_eq!(
            refused.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{error:?}: the post-loss quantum must not join once the fault error latched coverage"
        );
    }
}

#[test]
fn merge_stash_records_shed_floor_and_exhaustion() {
    // C5: merged-overflow sheds record their minimum position; a
    // shed outcome without a position records exhaustion.
    let domain = NativeDomainId::mint();
    let call = |token: Option<u64>| {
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
            token,
        ))
    };
    let mut report = TickReport::scripted(
        (0..MAX_INSTANCES)
            .map(|n| call(Some(100 + n as u64)))
            .collect(),
        Vec::new(),
    );
    assert_eq!(
        report.merge_stashed_outcomes(vec![call(Some(200)), call(Some(201))]),
        2
    );
    assert_eq!(report.shed_floor(), Some(100));
    assert!(!report.exhausted());
    // A full invalidation batch sheds the stashed positive: an
    // unpositioned shed records exhaustion.
    let invalidation = || {
        TickOutcome::Invalidation(Invalidation {
            domain,
            scope: InvalidationScope::FaultEra,
            position: Some(300),
        })
    };
    let mut report = TickReport::scripted(
        (0..MAX_INSTANCES).map(|_| invalidation()).collect(),
        Vec::new(),
    );
    assert_eq!(report.merge_stashed_outcomes(vec![call(None)]), 1);
    assert!(report.exhausted());
}
fn retain_scripted_event_cursor(io: &mut ScriptIo) {
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| crate::events::record_bytes(&record.base))
        .collect();
    let bound = records.len();
    io.event_drain = Some(crate::events::EventDrain::over(
        crate::events::ScriptedRecords::records(records, bound),
    ));
}

#[test]
fn live_discovery_read_error_is_sticky_until_h0_consumes_the_events_prefix() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    retain_scripted_event_cursor(&mut io);
    capture.service_live_discovery_with(|| anyhow::bail!("owned DISCOVERY unavailable"));
    capture.service_live_discovery_with(|| Ok(None));
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert!(report.outcomes().iter().any(|outcome| matches!(
        outcome,
        TickOutcome::Invalidation(loss) if matches!(loss.scope(), InvalidationScope::CoverageFailed)
    )));
    assert_eq!(io.event_drain.as_ref().unwrap().source().remaining(), 0);
}

#[test]
fn live_discovery_malformed_is_sticky_until_h0_consumes_the_events_prefix() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    io.call(1, 0);
    retain_scripted_event_cursor(&mut io);
    let mut discovery = crate::events::DiscoveryDrain::over(
        crate::events::ScriptedRecords::records(vec![vec![0]], 1),
    );
    capture.service_live_discovery_with(|| Ok(discovery.dequeue()));
    capture.service_live_discovery_with(|| Ok(None));
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(discovery.source().remaining(), 0);
    assert_eq!(io.event_drain.as_ref().unwrap().source().remaining(), 0);
}

/// Without key tracking the tick reads the ring itself; it too judges the
/// calls from before skipped hooks by the time they were made in.
#[test]
fn calls_checked_before_a_skip_join_in_a_plain_tick() {
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    let joined = prime(&mut capture, &mut io);
    for _ in 0..3 {
        io.call(1, 0);
    }
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| crate::events::record_bytes(&record.base))
        .collect();
    let mut drain =
        crate::events::EventDrain::over(crate::events::ScriptedRecords::records(records, 4));
    io.checked_events_end(&drain, None);
    io.hooks.unseen = 1;
    io.call(1, 0);
    let late = io.records.pop_back().unwrap();
    let late = crate::events::record_bytes(&late.base);
    drain.source_mut().push_record(late);
    io.event_drain = Some(drain);

    let report = capture.tick_with(&mut io).unwrap();
    let routes: Vec<_> = report.calls().map(|call| call.route()).collect();
    assert_eq!(routes, [joined; 3]);
    let report = capture.tick_with(&mut io).unwrap();
    let routes: Vec<_> = report.calls().map(|call| call.route()).collect();
    assert_eq!(routes, [Route::Unknown(UnknownReason::FaultEra)]);
}

fn prime(capture: &mut SemanticCapture, io: &mut ScriptIo) -> Route {
    io.call(1, 0);
    let report = capture.tick_with(io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(capture.router.ranges_retained(), 2);
    assert!(matches!(
        report.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    report.calls().next().unwrap().route()
}
#[test]
fn healthy_nonempty_tick_and_cached_join_use_one_instance() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let joined = prime(&mut capture, &mut io);
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(report.calls().next().unwrap().route(), joined);
    let call = report.calls().next().unwrap();
    assert_eq!(call.position(), call.token());
    assert_eq!(call.domain(), io.domain);
    let endpoint = call.endpoint().expect("retained owned endpoint");
    assert_eq!(endpoint.file_slot, 0);
    assert_eq!(endpoint.offset, 0x1200);
    assert_eq!(capture.router.instances_minted(), 1);
}
#[test]
fn exit_tick_collected_call_joins_before_terminal_retirement() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let joined = prime(&mut capture, &mut io);
    // The primed task exits before this tick: swap its binding pin
    // for one on an exited process, so the terminal sweep retires
    // it in the same tick that collects the call below.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.tasks.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    io.call(1, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 1);
    assert_eq!(
        report.calls().next().unwrap().route(),
        joined,
        "an already-collected call must join before the exit retires its image"
    );
}
#[test]
fn exit_tick_keeps_never_scanned_key_pending_until_expiry() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    prime(&mut capture, &mut io);
    // A second key of the same task never scans: its job keeps failing.
    io.fail_file = Some(1);
    io.semantic_call("C_Sign", 1, 0);
    let pending_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        pending_tick.calls().next().is_none(),
        "the unscanned key stays pending"
    );
    assert_eq!(capture.router.pending_len(), 1);
    // The task exits before the key's first scan admits it: swap its
    // binding pin for one on an exited process.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.tasks.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    let exit_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        exit_tick.outcomes().iter().any(|o| matches!(
            o,
            TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))
        )),
        "the exit still retires the task"
    );
    assert!(
        exit_tick.calls().next().is_none(),
        "a never-scanned key stays pending across retirement, never sheds as retired"
    );
    assert_eq!(capture.router.pending_len(), 1);
    // Past its job deadline the kept call ends as a counted refusal.
    io.advance_now(Duration::from_secs(3));
    let shed_tick = capture.tick_with(&mut io).unwrap();
    let shed: Vec<_> = shed_tick.calls().collect();
    assert_eq!(shed.len(), 1);
    assert_eq!(shed[0].route(), Route::Unknown(UnknownReason::Unobserved));
}
/// A call shaped like `ScriptIo::semantic_call` for any cookie: the
/// endpoint slot, file stamps and entry IP moved to `file` (C_Sign
/// shape), so the scan ranges prove it like the fixture's own file.
fn call_file(io: &mut ScriptIo, cookie: u64, file: u32) {
    io.call(cookie, 0);
    let record = io.records.back_mut().unwrap();
    record.base.event.slot = file * 2 + 1;
    record.base.continuity.entry_stamp.file_slot_plus1 = (file + 1) as u16;
    record.base.continuity.return_stamp.file_slot_plus1 = (file + 1) as u16;
    record.base.continuity.entry_ip += u64::from(file) * 0x4000 + 0x100;
}
#[test]
fn bound_held_key_scans_once_its_pin_arrives() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    // Every process counts as post-attach: pin-less calls hold for the
    // imminent binding instead of shedding.
    capture.retention.attach_boot_ns = Some(0);
    prime(&mut capture, &mut io);
    // A second key of the bound task holds pin-less: no job queued.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    assert!(capture.work.jobs.is_empty());
    // The pin arrives with no new calls: the held key still scans.
    io.targets_absent = false;
    let admitted = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = admitted.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a bound held key scans once its pin arrives, without waiting for new calls"
    );
}
#[test]
fn bound_held_requeue_is_bounded_per_pass_and_resumes() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    capture.limits.scans = 1;
    // Bind two tasks under distinct pins (one pin per task, as the
    // coordinator's custody Arcs arrive).
    let pin_a = io.pin.clone();
    let pin_b = Arc::new(PidPin::open(std::process::id()).unwrap());
    io.pin = pin_a.clone();
    io.call(1, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    io.pin = pin_b.clone();
    io.call(2, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.tasks.bindings.len(), 2);
    // Hold one more key per task pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 2, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    assert!(capture.work.jobs.is_empty());
    io.targets_absent = false;
    // One admission per pass (the scan bound), resuming across passes;
    // each pass serves its key's own pin.
    io.pin = pin_a.clone();
    let first = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        first
            .calls()
            .filter(|call| matches!(call.route(), Route::Joined(_)))
            .count(),
        1,
        "the first pass admits one held key"
    );
    assert_eq!(capture.router.pending_len(), 1);
    io.pin = pin_b.clone();
    let second = capture.tick_with(&mut io).unwrap();
    assert_eq!(
        second
            .calls()
            .filter(|call| matches!(call.route(), Route::Joined(_)))
            .count(),
        1,
        "the resume pass admits the remaining held key"
    );
    assert_eq!(capture.router.pending_len(), 0);
    assert_eq!(
        first.scans + second.scans,
        2,
        "each held key scans exactly once (no double queueing)"
    );
}
#[test]
fn held_requeue_skips_retired_keys_and_admits_live_ones() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    // Bind two tasks under distinct pins (one pin per task, as the
    // coordinator's custody Arcs arrive).
    let pin_b = Arc::new(PidPin::open(std::process::id()).unwrap());
    prime(&mut capture, &mut io);
    io.pin = pin_b.clone();
    io.call(2, 0);
    let primed = capture.tick_with(&mut io).unwrap();
    assert!(matches!(
        primed.calls().next().unwrap().route(),
        Route::Joined(_)
    ));
    assert_eq!(capture.tasks.bindings.len(), 2);
    // A second key of each bound task holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    call_file(&mut io, 2, 1);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 2);
    // Task 1 exits before its held key scans: swap its binding pin for
    // one on an exited process.
    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn true");
    let pid = child.id();
    let exited_pin = Arc::new(PidPin::test_pidfd_only(pid));
    child.wait().expect("reap true");
    assert!(
        exited_pin.wait_ready(Some(Duration::ZERO)).unwrap_or(false),
        "exited pin must read ready"
    );
    capture.tasks.bindings.get_mut(&1).expect("primed binding").pin = exited_pin;
    io.targets_absent = false;
    let exit_tick = capture.tick_with(&mut io).unwrap();
    assert!(
        exit_tick.outcomes().iter().any(|o| matches!(
            o,
            TickOutcome::Invalidation(i)
                if matches!(i.scope(), InvalidationScope::TaskRetired(1))
        )),
        "the exit still retires the task"
    );
    // The live task's held key scans and joins; the retired task's held
    // key stays pending with no wasted scan job.
    assert!(
        exit_tick
            .calls()
            .any(|call| call.image().task_cookie == 2 && matches!(call.route(), Route::Joined(_))),
        "the live held key joins once its pin arrives"
    );
    assert_eq!(capture.router.pending_len(), 1);
    assert!(
        capture.work.jobs.is_empty(),
        "no scan job is queued for a retired held key"
    );
}
#[test]
fn held_requeue_admits_bound_key_when_bindings_full() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    capture.retention.attach_boot_ns = Some(0);
    prime(&mut capture, &mut io);
    // A second key of the bound task holds pin-less.
    io.targets_absent = true;
    io.semantic_call("C_Sign", 1, 0);
    let held = capture.tick_with(&mut io).unwrap();
    assert!(held.calls().next().is_none());
    assert_eq!(capture.router.pending_len(), 1);
    // Bindings fill while the key waits (another task binds): the
    // bound key still requeues, since the accept path skips its
    // bindings check for an already-bound task.
    capture.limits.bindings = 1;
    io.targets_absent = false;
    let admitted = capture.tick_with(&mut io).unwrap();
    let joined: Vec<_> = admitted.calls().collect();
    assert_eq!(joined.len(), 1);
    assert!(
        matches!(joined[0].route(), Route::Joined(_)),
        "a bound held key is not starved by a full bindings table"
    );
}
