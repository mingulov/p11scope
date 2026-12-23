use crate::events::{
    BoundedRecord, BoundedRecordSource, EventsDomain, RecordSource, ScriptedRecords,
};
use crate::semantics_edge::resources::SemanticResourcePool;
use crate::semantics_objects::journal::tests::{
    COOKIE, ENTRY_NS, EXEC, abandon_bytes, begin_bytes, begin_bytes_image, end_bytes_absent,
    function_id,
};
use p11scope_ebpf_common::object_wire::publish_object_descriptors;

fn collect(
    owner: &mut JointCaptureOwner,
    pool: &SemanticResourcePool,
    retained: &SessionDrainProducers,
    events: &EventsDomain,
    records: impl IntoIterator<Item = Vec<u8>>,
) -> RawJointQuantum {
    assert!(retained.matches_events(events));
    let mut drain = EventDrain::over_domain(ScriptedRecords::records(records, 8), events.clone());
    RawJointQuantum::collect_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        8,
        &SteadyFault(Cell::new(None)),
        retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap()
}

#[test]
fn joint_raw_adapter_equal_id_foreign_allocation_refuses_genuine_raw() {
    let events = EventsDomain::test_standin(0xb222);
    let retained = producers(&events);
    let foreign = SessionDrainProducers::test_pair(
        retained.native_domain(),
        EventsDomain::test_standin(events.id()),
    );
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let raw = collect(&mut owner, &pool, &retained, &events, []);
    let before = pool.snapshot().charged_bytes;
    assert!(raw.matches_producers(&retained));
    owner.adapter.session.resource_producers = Some(foreign);
    assert_eq!(
        raw.ready_for_ingest(owner.adapter(), &retained),
        Err(RawQuantumRefusal::ForeignCapture),
        "the adapter's retained allocation is checked independently of the raw owner"
    );
    assert_eq!(pool.snapshot().charged_bytes, before);
    assert_eq!(owner.adapter.consumed_through_for_test(), 0);
}

#[test]
fn joint_raw_disposal_refunds_only_owned_roles() {
    let events = EventsDomain::test_standin(0xb223);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let baseline = pool.snapshot().charged_bytes;
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    owner.ledger_mut().prepare_capacity().unwrap();
    let table_baseline = pool.snapshot().charged_bytes;
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    let mut raw = collect(
        &mut owner,
        &pool,
        &retained,
        &events,
        [begin.to_vec(), end.to_vec()],
    );
    let origin = raw.ordinary[0].joint_resource.unwrap();
    let report = crate::semantic_capture::deliver_collected_raw_for_resource_test(
        &mut raw,
        retained.native_domain(),
    );
    assert!(!report.outcomes().is_empty());
    assert!(raw.h0_reported && raw.ordinary.is_empty() && !raw.h0_pending);

    // Resource-only roles over the collector's actual original BEGIN/END.
    // These memberships grant no admission, model registration or seal.
    owner
        .ledger_mut()
        .charge_h8open_from_raw(100, 100, origin.reservation())
        .unwrap();
    let h8 = owner.ledger().h8_reservation(100).unwrap();
    owner
        .ledger_mut()
        .charge_model_from_open(200, 200, &h8)
        .unwrap();
    let staged = owner
        .ledger_mut()
        .charge_collected(retained.native_domain(), 300, 300, Some(&origin))
        .unwrap();
    let association = owner
        .ledger_mut()
        .mint_keyassoc_from_stage(400, Some(&staged))
        .unwrap();
    let other_begin = begin_bytes(2, 1, function_id("C_Sign"), 0);
    let other = collect(
        &mut owner,
        &pool,
        &retained,
        &events,
        [other_begin.to_vec()],
    );
    let before = pool.snapshot().charged_bytes;
    assert_eq!(owner.ledger().census(), 2);
    assert_eq!(owner.ledger().charged_bytes(), 1_000);
    let identity = raw.h0_identity();
    let disposed = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::NoAdmission)
        .unwrap_or_else(|(_, reason)| panic!("owned disposal: {reason:?}"));
    assert_eq!(disposed.reason(), RawDisposeReason::NoAdmission);
    assert!(disposed.failure().is_some());
    assert!(disposed.identity() == identity);
    let prepaid = disposed.prepaid_bytes();
    assert!(
        prepaid > 0,
        "the original negative and following audit remain paid"
    );
    let disposed_frontier = disposed.frontier();
    assert!(disposed_frontier == owner.adapter.consumed_frontier());
    assert_eq!(disposed.validate_owner(owner.adapter(), &retained), Ok(()));
    assert_eq!(owner.ledger().census(), 2, "the other raw role survives");
    assert_eq!(owner.ledger().staged(), 1);
    assert_eq!(owner.ledger().charged_bytes(), 1_000);
    assert!(owner.ledger().h8_reservation(100).is_some());
    assert_eq!(
        pool.snapshot().charged_bytes,
        before - RawJointQuantum::storage_bytes(8) - OWNED_ALLOCATION_PADDING + prepaid,
        "physical raw buffers refund while the original negative/audit allowance stays paid"
    );
    let _ = other
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::Capacity)
        .unwrap_or_else(|(_, reason)| panic!("second disposal: {reason:?}"));
    assert!(disposed.frontier() == disposed_frontier);
    assert_eq!(owner.ledger().census(), 1);
    owner.ledger_mut().release_h8open(100);
    assert_eq!(owner.ledger().charged_bytes(), 900);
    owner.ledger_mut().release_model(200);
    assert_eq!(owner.ledger().charged_bytes(), 700);
    owner
        .ledger_mut()
        .release_collected(retained.native_domain(), 300);
    assert_eq!(owner.ledger().charged_bytes(), 400);
    owner.ledger_mut().release_keyassoc(association);
    assert_eq!(owner.ledger().census(), 0);
    assert_eq!(owner.ledger().charged_bytes(), 0);
    assert_eq!(pool.snapshot().charged_bytes, table_baseline + prepaid);
    drop(disposed);
    assert_eq!(
        pool.snapshot().charged_bytes,
        table_baseline,
        "only dropping the actual negative owner refunds its full allowance"
    );
    drop(owner);
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn joint_raw_disposal_refuses_foreign_and_undelivered_input_without_mutation() {
    let events = EventsDomain::test_standin(0xb224);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    let mut raw = collect(
        &mut owner,
        &pool,
        &retained,
        &events,
        [begin.to_vec(), end.to_vec()],
    );
    let identity = raw.h0_identity();
    let charged = pool.snapshot().charged_bytes;
    let foreign = SessionDrainProducers::test_pair(
        retained.native_domain(),
        EventsDomain::test_standin(events.id()),
    );
    raw = match raw.dispose_without_ingest(&mut owner, &foreign, RawDisposeReason::NoAdmission) {
        Err((raw, reason)) => {
            assert_eq!(reason, RawQuantumRefusal::ForeignCapture);
            raw
        }
        Ok(_) => panic!("foreign allocation disposed the original"),
    };
    let mut other_owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    assert!(other_owner.adapter.bind_resource_producers(&retained));
    raw = match raw.dispose_without_ingest(
        &mut other_owner,
        &retained,
        RawDisposeReason::NoAdmission,
    ) {
        Err((raw, reason)) => {
            assert_eq!(reason, RawQuantumRefusal::ForeignLedger);
            raw
        }
        Ok(_) => panic!("foreign ledger disposed the original"),
    };
    raw = match raw.dispose_without_ingest(&mut owner, &retained, RawDisposeReason::NoAdmission) {
        Err((raw, reason)) => {
            assert_eq!(reason, RawQuantumRefusal::H0Undelivered);
            raw
        }
        Ok(_) => panic!("ordinary facts were discarded before actual H0 delivery"),
    };
    assert!(raw.h0_identity() == identity);
    assert_eq!(raw.ordinary.len(), 1);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert!(!owner.adapter.is_tainted((COOKIE, EXEC)));
    assert_eq!(owner.adapter.consumed_through_for_test(), 0);
    assert_eq!(other_owner.adapter.consumed_through_for_test(), 0);
    let _ = crate::semantic_capture::deliver_collected_raw_for_resource_test(
        &mut raw,
        retained.native_domain(),
    );
    raw = match raw.dispose_without_ingest(&mut owner, &retained, RawDisposeReason::Empty) {
        Err((raw, reason)) => {
            assert_eq!(reason, RawQuantumRefusal::DispositionMismatch);
            raw
        }
        Ok(_) => panic!("nonempty raw was labeled empty"),
    };
    let negative = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::NoAdmission)
        .unwrap_or_else(|(_, reason)| panic!("actual H0 disposition: {reason:?}"));
    assert!(negative.identity() == identity);
    assert_eq!(negative.validate_owner(owner.adapter(), &retained), Ok(()));
    assert_eq!(
        negative.validate_owner(other_owner.adapter(), &retained),
        Err(RawQuantumRefusal::ForeignLedger)
    );
    // No journal key existed at this disposal, so the image is not
    // provably another caller's: the interval is fenced as loss, the
    // image itself is not refused.
    assert!(!owner.adapter.is_tainted((COOKIE, EXEC)));
    assert!(owner.adapter.voids_through_for_test(negative.frontier()));
    assert_eq!(owner.ledger().census(), 0);
}

#[test]
fn joint_empty_and_capacity_raw_dispositions_need_no_drain_grant() {
    let events = EventsDomain::test_standin(0xb225);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 4), events);
    let raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    let empty = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::Empty)
        .unwrap_or_else(|(_, reason)| panic!("genuine empty disposition: {reason:?}"));
    assert!(empty.failure().is_none());
    assert!(owner.adapter.domains.keys.is_empty() && owner.adapter.session.drain_pins.is_empty());
    assert_eq!(owner.adapter.consumed_through_for_test(), 0);
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    drain.source_mut().push_record(begin.to_vec());
    let raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        1,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    assert_eq!(raw.attempted, raw.capacity);
    assert!(raw.ordinary.is_empty());
    let capacity = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::Capacity)
        .unwrap_or_else(|(_, reason)| panic!("pre-completion capacity disposal: {reason:?}"));
    assert_eq!(
        capacity.failure().map(|failure| failure.gap),
        Some(crate::semantics_objects::journal::JournalGap::PregrantRawLoss)
    );
    assert_eq!(capacity.pregrant_losses(), &[1]);
    // The capacity-lost BEGIN is still open in this quantum: its
    // terminal is expected-absent and the image is quarantined, but
    // only up to the disposal's fence (ruling O6-2b): the next
    // admission above it lifts the quarantine.
    assert!(owner.adapter.is_tainted((COOKIE, EXEC)));
    assert!(owner.adapter.taint_lifts_at_fence_for_test((COOKIE, EXEC)));
    assert!(owner.adapter.voids_through_for_test(capacity.frontier()));
    assert_eq!(owner.ledger().census(), 0);
    assert_eq!(owner.adapter.consumed_through_for_test(), 1);
    let capacity_frontier = capacity.frontier();
    assert!(capacity_frontier == owner.adapter.consumed_frontier());
    assert!(owner.adapter.domains.keys.is_empty() && owner.adapter.session.drain_pins.is_empty());
    drain
        .source_mut()
        .push_record(end_bytes_absent(&begin, 0, ENTRY_NS + 100).to_vec());
    let mut next = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        1,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .expect("genuine negative consumption permits the next real collection");
    assert_eq!(
        next.ordinary.len(),
        1,
        "q2 retains the genuine original END"
    );
    let report = crate::semantic_capture::deliver_collected_raw_for_resource_test(
        &mut next,
        retained.native_domain(),
    );
    assert!(!report.outcomes().is_empty());
    let _ = next
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::NoAdmission)
        .unwrap_or_else(|(_, reason)| panic!("genuine END negative disposition: {reason:?}"));
    assert_eq!(owner.adapter.consumed_through_for_test(), 2);
    assert!(capacity.frontier() == capacity_frontier);
    assert_eq!(owner.ledger().census(), 0);
    assert!(owner.adapter.is_tainted((COOKIE, EXEC)));
}

#[test]
fn joint_stopped_raw_has_only_a_terminal_negative_disposition() {
    let events = EventsDomain::test_standin(0xb226);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let raw = collect(&mut owner, &pool, &retained, &events, [begin.to_vec()]);
    let (adapter, model) = owner.parts();
    let _ = adapter.stop(model);
    assert_eq!(
        raw.ready_for_ingest(owner.adapter(), &retained),
        Err(RawQuantumRefusal::Stopped)
    );
    let negative = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::TerminalLoss)
        .unwrap_or_else(|(_, reason)| panic!("stopped raw disposal: {reason:?}"));
    assert_eq!(negative.failure().unwrap().gap, JournalGap::Stopped);
    assert_eq!(owner.ledger().census(), 0);
    assert!(owner.adapter.stream.stopped);
}

#[test]
fn joint_unlocalizable_raw_loss_never_becomes_an_empty_prefix() {
    let events = EventsDomain::test_standin(0xb227);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events);
    let raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    assert!(raw.ordered.is_empty());
    assert_eq!(raw.audit.malformed_delta, 1);
    let raw = match raw.dispose_without_ingest(&mut owner, &retained, RawDisposeReason::Empty) {
        Err((raw, reason)) => {
            assert_eq!(reason, RawQuantumRefusal::DispositionMismatch);
            raw
        }
        Ok(_) => panic!("malformed input was relabeled as empty"),
    };
    let negative = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::TerminalLoss)
        .unwrap_or_else(|(_, reason)| panic!("malformed raw disposal: {reason:?}"));
    assert_eq!(negative.failure().unwrap().gap, JournalGap::Malformed);
    assert!(owner.adapter.stream.invalidated && owner.adapter.stream.stream_broken);
    assert_eq!(owner.adapter.consumed_through_for_test(), 0);
    assert_eq!(owner.ledger().census(), 0);
}

#[test]
fn joint_unlinked_broken_stream_resyncs_next_collect() {
    // man-1 Cause 1: one failed quantum (malformed input stands in for
    // the live single-discard quantum) breaks the adapter stream; an
    // S1-only (unlinked) lane must re-sync the next quantum on a fresh
    // stream instead of refusing Gap forever and stranding the run.
    let events = EventsDomain::test_standin(0xd15c);
    let retained =
        SessionDrainProducers::test_pair_unlinked(NativeDomainId::mint(), events.clone());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
    let raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    assert_eq!(raw.audit.malformed_delta, 1);
    raw.dispose_without_ingest(&mut owner, &retained, RawDisposeReason::TerminalLoss)
        .unwrap_or_else(|(_, reason)| panic!("malformed raw disposal: {reason:?}"));
    assert!(
        owner.adapter.stream.invalidated && owner.adapter.stream.stream_broken,
        "the failed disposal breaks the stream"
    );
    // The next tick's Idle collect on the same unlinked lane re-syncs.
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    );
    assert!(
        next.is_ok(),
        "an unlinked lane re-syncs after a break: {:?}",
        next.err()
    );
    assert!(
        !(owner.adapter.stream.invalidated || owner.adapter.stream.stream_broken),
        "the re-sync clears the broken stream"
    );
}

/// A linked lane keeps the exact boundary: an advanced cut past the
/// resync point still refuses Prefix.
#[test]
fn joint_birth_cut_linked_lane_keeps_exact_prefix() {
    let events = EventsDomain::test_standin(0xb101);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 8), events.clone());
    RawJointQuantum::collect_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        8,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    let mut advanced_drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 8), events.clone());
    advanced_drain.poll(Some(1), |_| std::ops::ControlFlow::Continue(()));
    let advanced = advanced_drain.consumption_cut().unwrap();
    assert!(
        matches!(
            owner.adapter_mut().resolve_birth_cut(&advanced, &retained),
            Err(crate::semantics_objects::journal::BirthCutRefusal::Prefix)
        ),
        "a linked lane refuses past-boundary cuts"
    );
}

#[test]
fn joint_unlinked_discarded_stream_resyncs_next_collect() {
    // The live break trigger is a discarded ring reservation
    // (discarded_delta = 1, kernel-overwritten), not a malformed
    // record: break the adapter stream with a discard on an unlinked
    // lane and assert the next collect re-syncs. Twin of the
    // malformed-break test above, which stays as the second twin.
    struct DiscardingRecords {
        inner: ScriptedRecords,
        discarded: std::rc::Rc<Cell<u64>>,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            self.inner.next_record()
        }
        fn discarded(&self) -> u64 {
            self.discarded.get()
        }
    }
    impl BoundedRecordSource for DiscardingRecords {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            self.inner.positions()
        }
        fn consumer(&self) -> usize {
            self.inner.consumer()
        }
        fn bounded_record(
            &mut self,
            stop: usize,
        ) -> anyhow::Result<BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
            self.inner.bounded_record(stop)
        }
    }
    let events = EventsDomain::test_standin(0xd15c);
    let retained =
        SessionDrainProducers::test_pair_unlinked(NativeDomainId::mint(), events.clone());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let counter = std::rc::Rc::new(Cell::new(0));
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            inner: ScriptedRecords::records([], 4),
            discarded: counter.clone(),
        },
        events.clone(),
    );
    let fault = SteadyFault(Cell::new(None));
    let mut raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &fault,
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    counter.set(1);
    raw.continue_collect_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        1,
        &fault,
        &retained,
        owner.adapter_mut(),
    )
    .unwrap();
    assert_eq!(raw.audit.malformed_delta, 0, "no malformed input here");
    assert_eq!(raw.audit.discarded_delta, 1, "one discarded reservation");
    raw.dispose_without_ingest(&mut owner, &retained, RawDisposeReason::TerminalLoss)
        .unwrap_or_else(|(_, reason)| panic!("discarded raw disposal: {reason:?}"));
    assert!(
        owner.adapter.stream.invalidated && owner.adapter.stream.stream_broken,
        "the failed disposal breaks the stream"
    );
    // The next tick's collect on the same unlinked lane re-syncs.
    let later = std::rc::Rc::new(Cell::new(1));
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            inner: ScriptedRecords::records([], 4),
            discarded: later,
        },
        events.clone(),
    );
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    );
    assert!(
        next.is_ok(),
        "an unlinked lane re-syncs after a discard break: {:?}",
        next.err()
    );
    assert!(
        !(owner.adapter.stream.invalidated || owner.adapter.stream.stream_broken),
        "the re-sync clears the broken stream"
    );
}

#[test]
fn joint_linked_broken_stream_resyncs_above_a_fenced_loss() {
    // A journal-linked lane re-syncs after an unlocalized raw disposal,
    // like an S1-only lane, but only above a fence: the disposal names
    // its gap, refuses every key and voids staged custody, and the
    // consumed interval it covered is voided, so no later birth can
    // certify the lost window.
    let events = EventsDomain::test_standin(0x61a9);
    let retained = producers(&events);
    assert!(retained.journal_linked());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
    let raw = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .unwrap();
    let disposed = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::TerminalLoss)
        .unwrap_or_else(|(_, reason)| panic!("malformed raw disposal: {reason:?}"));
    assert_eq!(
        disposed.failure().map(|failure| failure.gap),
        Some(crate::semantics_objects::journal::JournalGap::Malformed),
        "the disposal discloses its named gap"
    );
    assert!(
        owner.adapter.stream.invalidated && owner.adapter.stream.stream_broken,
        "the failed disposal breaks the stream"
    );
    let lost_through = owner.adapter.stream.consumed_through;
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    );
    assert!(
        next.is_ok(),
        "a linked lane re-syncs after a fenced break: {:?}",
        next.err()
    );
    assert!(
        !(owner.adapter.stream.invalidated || owner.adapter.stream.stream_broken),
        "the re-sync clears the broken stream"
    );
    assert_eq!(
        *owner.adapter.stream.voided_through, lost_through,
        "the fence lands exactly on the consumed history, never above it"
    );
}

#[test]
fn joint_linked_invalidated_stream_at_ordinal_exhaustion_keeps_gap_refusal() {
    // The ordinal-exhaustion guard: an invalidated linked stream whose
    // consumption ordinal is spent has no frontier to fence, so it keeps
    // the fail-closed Gap refusal instead of re-syncing.
    let events = EventsDomain::test_standin(0x61ab);
    let retained = producers(&events);
    assert!(retained.journal_linked());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    owner.adapter.stream.stream_broken = true;
    owner.adapter.stream.invalidated = true;
    owner.adapter.stream.consumed_through = u64::MAX;
    let mut drain =
        EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
    let next = RawJointQuantum::collect_bounded_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        None,
        &SteadyFault(Cell::new(None)),
        &retained,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    );
    let err = next.err();
    assert!(
        matches!(
            err,
            Some(RawQuantumRefusal::Cut(
                crate::semantics_objects::journal::BirthCutRefusal::Gap
            ))
        ),
        "an exhausted ordinal stays fail-closed: {err:?}"
    );
}

#[test]
fn joint_linked_broken_stream_without_disposal_keeps_gap_refusal() {
    // Failure twin: a linked stream broken outside an unlocalized
    // disposal (staged custody still held across the hole) keeps the
    // fail-closed Gap refusal; so does a stopped adapter.
    let events = EventsDomain::test_standin(0x61aa);
    let retained = producers(&events);
    assert!(retained.journal_linked());
    for stopped in [false, true] {
        let pool = SemanticResourcePool::default();
        let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
        owner.adapter.stream.stream_broken = true;
        owner.adapter.stream.invalidated = stopped;
        owner.adapter.stream.stopped = stopped;
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
        let next = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &publish_object_descriptors(),
            4,
            None,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            owner.adapter_mut(),
        );
        let err = next.err();
        assert!(
            matches!(
                err,
                Some(RawQuantumRefusal::Cut(
                    crate::semantics_objects::journal::BirthCutRefusal::Gap
                ))
            ),
            "stopped={stopped}: the break stays fail-closed: {err:?}"
        );
    }
}

#[test]
fn joint_linked_ingest_break_voids_then_resyncs_above_a_fence() {
    // A linked stream broken while ingesting (no raw disposal) keeps
    // the fail-closed Gap until the owner ends Joint for every key; the
    // next collect then re-syncs above a fence on the consumed history.
    let events = EventsDomain::test_standin(0x61ac);
    let retained = producers(&events);
    assert!(retained.journal_linked());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let collect = |owner: &mut JointCaptureOwner| {
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::records([vec![1, 2, 3]], 1), events.clone());
        RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &publish_object_descriptors(),
            4,
            None,
            &SteadyFault(Cell::new(None)),
            &retained,
            |bytes| pool.reserve(bytes),
            owner.adapter_mut(),
        )
        .map(|_| ())
    };
    assert_eq!(
        owner.void_ingest_break(),
        Ok(false),
        "a healthy stream is never voided"
    );
    owner.adapter.stream.stream_broken = true;
    owner.adapter.stream.consumed_through = 7;
    assert!(
        matches!(
            collect(&mut owner),
            Err(RawQuantumRefusal::Cut(
                crate::semantics_objects::journal::BirthCutRefusal::Gap
            ))
        ),
        "the ingest break alone stays fail-closed"
    );
    assert_eq!(owner.void_ingest_break(), Ok(true));
    assert!(
        owner.adapter.stream.invalidated,
        "the break is now an unlocalized loss"
    );
    assert_eq!(owner.adapter.audit.last_audit_failure, Some(7));
    assert_eq!(
        owner.void_ingest_break(),
        Ok(false),
        "an invalidated stream is not voided twice"
    );
    assert!(collect(&mut owner).is_ok(), "the next collect re-syncs");
    assert_eq!(
        *owner.adapter.stream.voided_through, 7,
        "fenced at the consumed history"
    );
    assert!(!(owner.adapter.stream.stream_broken || owner.adapter.stream.invalidated));
}

#[test]
fn joint_ingest_break_prepaid_storage_covers_fenced_void() {
    // Keyrows C1 twin 4 (owner level): the ingest-break void prepays
    // exactly the bound it computed, names IngestBreakLoss, records
    // its fence, and charges the pool only the prepaid bytes.
    let events = EventsDomain::test_standin(0xf11c);
    let retained = producers(&events);
    assert!(retained.journal_linked());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    owner.adapter.stream.stream_broken = true;
    owner.adapter.stream.consumed_through = 7;
    let bound = owner
        .void_storage_bound_for_test()
        .expect("finite void bound");
    let before = pool.snapshot().charged_bytes;
    assert_eq!(owner.void_ingest_break(), Ok(true));
    let pending = owner.pending_void_for_test().expect("pending void");
    assert_eq!(pending.gap, JournalGap::IngestBreakLoss);
    assert_eq!(pending.fence, Some(7), "the void records its fence");
    let bytes = owner.pending_void_bytes_for_test().expect("prepaid bytes");
    assert_eq!(bytes, bound, "the void prepaid the bound it computed");
    assert_eq!(
        pool.snapshot().charged_bytes,
        before + bytes,
        "only the prepaid lease is charged"
    );
}

#[test]
fn joint_ingest_break_void_keeps_stopped_and_exhausted_lanes_fail_closed() {
    let events = EventsDomain::test_standin(0x61ad);
    let pool = SemanticResourcePool::default();
    let _ = &events;
    for (stopped, exhausted) in [(true, false), (false, true)] {
        let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
        owner.adapter.stream.stream_broken = true;
        owner.adapter.stream.stopped = stopped;
        if exhausted {
            owner.adapter.stream.consumed_through = u64::MAX;
        }
        assert_eq!(owner.void_ingest_break(), Ok(false));
        assert!(!owner.adapter.stream.invalidated);
    }
}

#[test]
fn joint_void_break_dispose_counts_dispose_side_break() {
    // Failure twin: disposing a non-empty quantum collected without cuts
    // (no birth cut, non-contiguous) breaks the stream through the dispose
    // arm (joint_driver.rs dispose_without_ingest) and counts exactly one
    // dispose-side break, leaving the ingest counter at zero.
    let events = EventsDomain::test_standin(0xb230);
    let retained = producers(&events);
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    owner.ledger_mut().prepare_capacity().unwrap();
    let before = owner.adapter.joint_void_diagnosis();
    assert_eq!(
        (before.break_dispose, before.break_ingest),
        (0, 0),
        "a fresh adapter counts no breaks"
    );
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    let mut raw = collect(
        &mut owner,
        &pool,
        &retained,
        &events,
        [begin.to_vec(), end.to_vec()],
    );
    let report = crate::semantic_capture::deliver_collected_raw_for_resource_test(
        &mut raw,
        retained.native_domain(),
    );
    assert!(!report.outcomes().is_empty());
    assert!(raw.h0_reported && raw.ordinary.is_empty() && !raw.h0_pending);
    let _ = raw
        .dispose_without_ingest(&mut owner, &retained, RawDisposeReason::NoAdmission)
        .unwrap_or_else(|(_, reason)| panic!("owned disposal: {reason:?}"));
    assert!(
        owner.adapter.stream_broken_for_test(),
        "the non-contiguous disposal breaks the stream"
    );
    let after = owner.adapter.joint_void_diagnosis();
    assert_eq!(
        after.break_dispose, 1,
        "the dispose arm counts its own break"
    );
    assert_eq!(
        after.break_ingest, 0,
        "a dispose-side break never counts as ingest"
    );
}
