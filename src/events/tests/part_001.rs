
#[test]
fn discovery_drain_keeps_original_domain_allocation() {
    let retained = DiscoveryDomain::test_standin(0xf105);
    let original = DiscoveryDrain::over_domain(ScriptedRecords::records([], 0), retained.clone());
    assert!(original.same_domain(&retained.clone()));
    let same_id = DiscoveryDomain::test_standin(0xf105);
    assert_eq!(retained.id(), same_id.id());
    assert!(!original.same_domain(&same_id));
    assert!(!DiscoveryDrain::over(ScriptedRecords::records([], 0)).same_domain(&retained));
}

#[test]
fn joint_consumption_cut_keeps_original_cursor_identity() {
    let events = EventsDomain::test_standin(0xb110);
    let mut first = EventDrain::over_domain(ScriptedRecords::records([vec![0]], 1), events.clone());
    let second = EventDrain::over_domain(ScriptedRecords::records([], 0), events);
    let before = first.consumption_cut().unwrap();
    let foreign = second.consumption_cut().unwrap();
    assert!(!before.same_boundary(&foreign), "one map is not one cursor");
    assert!(before.is_initial());
    first.poll(Some(1), |_| panic!("malformed bytes"));
    let after = first.consumption_cut().unwrap();
    assert!(!before.same_boundary(&after));
    assert!(
        !after.clean_successor_of(&before),
        "malformed movement is a gap"
    );
    assert!(matches!(
        EventDrain::over(ScriptedRecords::records([], 0)).consumption_cut(),
        Err(EventsCutRefusal::Untracked)
    ));
}

#[test]
fn joint_consumption_cut_refuses_invalid_and_exhausted_snapshots() {
    for (consumer, producer) in [(16, 8), (0, 4097), (1, 8), (0, usize::MAX)] {
        let drain = EventDrain::over_test_domain(PendingHeadRecords { consumer, producer }, 0xb111);
        assert!(matches!(
            drain.consumption_cut(),
            Err(EventsCutRefusal::Positions)
        ));
    }
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::records([], 0), 0xb112);
    drain.malformed = u64::MAX;
    assert!(matches!(
        drain.consumption_cut(),
        Err(EventsCutRefusal::Exhausted)
    ));
}

fn numbered_call(seq: u64) -> Vec<u8> {
    record_bytes(&EventRecord {
        event: Event {
            event_type: event_type::CALL,
            root_affiliation: 0,
            ts_ns: seq,
            ..Default::default()
        },
        continuity: Default::default(),
    })
}

fn staged_script(
    records: Vec<Vec<u8>>,
    bound: usize,
    entry_cap: usize,
    byte_cap: usize,
) -> EventDrain<StagedEvents<ScriptedRecords>> {
    EventDrain::over(StagedEvents::with_caps(
        ScriptedRecords::records(records, bound),
        entry_cap,
        byte_cap,
    ))
}

fn polled_ts_ns(drain: &mut EventDrain<StagedEvents<ScriptedRecords>>) -> (Vec<u64>, bool) {
    polled_ts_ns_bounded(drain, None)
}

fn polled_ts_ns_bounded(
    drain: &mut EventDrain<StagedEvents<ScriptedRecords>>,
    quantum: Option<usize>,
) -> (Vec<u64>, bool) {
    let mut seen = Vec::new();
    let backlog = drain.poll(quantum, |event| {
        seen.push(event.ts_ns);
        ControlFlow::Continue(())
    });
    (seen, backlog)
}

#[test]
fn staged_events_preserve_ring_order_exactly_once() {
    let pushed: Vec<Vec<u8>> = (0..64).map(numbered_call).collect();
    let mut drain = staged_script(pushed, 64, 1024, 1024 * 1024);
    let outcome = drain.source_mut().stage(64, None);
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 64,
            saturated: false
        }
    );
    assert_eq!(drain.source_mut().staged_len(), 64);
    assert_eq!(drain.source_mut().inner_mut().remaining(), 0);
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert!(!backlog);
    assert_eq!(seen, (0..64).collect::<Vec<_>>());
    assert_eq!(drain.source_mut().staged_len(), 0);
    // Nothing is re-readable: a second drain sees nothing new.
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert!(seen.is_empty());
    assert!(!backlog);
}

#[test]
fn staged_events_entry_cap_stops_with_ring_remainder() {
    let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
    let mut drain = staged_script(pushed, 10, 4, 1024 * 1024);
    let outcome = drain.source_mut().stage(100, None);
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 4,
            saturated: true
        }
    );
    assert_eq!(drain.source_mut().staged_len(), 4);
    assert_eq!(drain.source_mut().inner_mut().remaining(), 6);
    // Bounded polls observe the queue boundary: an unbounded poll
    // would keep reading through to the ring once the queue runs dry.
    let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(4));
    assert_eq!(seen, vec![0, 1, 2, 3]);
    let outcome = drain.source_mut().stage(100, None);
    assert_eq!(outcome.staged, 4);
    assert!(outcome.saturated);
    let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(4));
    assert_eq!(seen, vec![4, 5, 6, 7]);
    let outcome = drain.source_mut().stage(100, None);
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 2,
            saturated: false
        }
    );
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert_eq!(seen, vec![8, 9]);
    assert!(!backlog);
}

#[test]
fn staged_events_byte_cap_bounds_staged_spans() {
    // Scripted ring spans are 8 bytes per record; two records fit in
    // 16 span bytes and the third stops the move.
    let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
    let mut drain = staged_script(pushed, 10, 1024, 16);
    let outcome = drain.source_mut().stage(100, None);
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 2,
            saturated: true
        }
    );
    assert_eq!(drain.source_mut().inner_mut().remaining(), 8);
    let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(2));
    assert_eq!(seen, vec![0, 1]);
}

#[test]
fn staged_events_cuts_chain_across_staging() {
    let pushed: Vec<Vec<u8>> = (0..6).map(numbered_call).collect();
    let mut drain = EventDrain::over_test_domain(
        StagedEvents::with_caps(ScriptedRecords::records(pushed, 6), 1024, 1024 * 1024),
        0xe5a6,
    );
    let cut0 = drain.consumption_cut().unwrap();
    assert!(cut0.is_initial());
    drain.source_mut().stage(3, None);
    assert_eq!(drain.source_mut().staged_len(), 3);
    // Staging moves bytes, not the logical consumer: the cut is
    // unchanged while nothing was consumed.
    let positions = drain.source.positions();
    assert_eq!(positions.consumer, 0);
    let cut1 = drain.consumption_cut().unwrap();
    assert!(cut1.same_boundary(&cut0));
    let (seen, _) = polled_ts_ns_bounded(&mut drain, Some(1));
    assert_eq!(seen, vec![0]);
    let cut2 = drain.consumption_cut().unwrap();
    assert!(!cut2.same_boundary(&cut1));
    assert!(cut2.clean_successor_of(&cut1));
    drain.source_mut().stage(3, None);
    let cut3 = drain.consumption_cut().unwrap();
    assert!(cut3.same_boundary(&cut2));
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert_eq!(seen, vec![1, 2, 3, 4, 5]);
    assert!(!backlog);
    let cut4 = drain.consumption_cut().unwrap();
    assert!(cut4.clean_successor_of(&cut3));
    assert!(cut4.is_drained());
}

#[test]
fn staged_events_stop_bounds_staging() {
    // Six scripted records end at byte offset 48; the stop bounds
    // the move there without tripping saturation.
    let pushed: Vec<Vec<u8>> = (0..6).map(numbered_call).collect();
    let mut drain = staged_script(pushed, 6, 1024, 1024 * 1024);
    let outcome = drain.source_mut().stage(100, Some(48));
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 6,
            saturated: false
        }
    );
    assert_eq!(drain.source_mut().inner_mut().remaining(), 0);
    let (post_q, backlog) =
        poll_events_to_position(&mut drain, 48, None, |_| ControlFlow::Continue(())).unwrap();
    assert!(!post_q);
    assert!(!backlog);
    // Two records committed after the stop read as post-Q, exactly
    // as on the bare ring.
    drain
        .source_mut()
        .inner_mut()
        .push_record(numbered_call(10));
    drain
        .source_mut()
        .inner_mut()
        .push_record(numbered_call(11));
    let (post_q, backlog) =
        poll_events_to_position(&mut drain, 48, None, |_| ControlFlow::Continue(())).unwrap();
    assert!(post_q);
    assert!(!backlog);
}

#[test]
fn staged_events_stop_leaves_beyond_stop_bytes_unstaged() {
    // Ten records with a stop after the sixth: six stage, four stay
    // on the ring, and the bounded read reports them post-Q.
    let pushed: Vec<Vec<u8>> = (0..10).map(numbered_call).collect();
    let mut drain = staged_script(pushed, 10, 1024, 1024 * 1024);
    let outcome = drain.source_mut().stage(100, Some(48));
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 6,
            saturated: false
        }
    );
    assert_eq!(drain.source_mut().inner_mut().remaining(), 4);
    let mut seen = Vec::new();
    let (post_q, backlog) = poll_events_to_position(&mut drain, 48, None, |event| {
        seen.push(event.ts_ns);
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(seen, vec![0, 1, 2, 3, 4, 5]);
    assert!(post_q);
    assert!(!backlog);
}

#[test]
fn staged_events_surface_kernel_discards_at_consume_time() {
    let mut script = ScriptedRecords::records([numbered_call(0)], 3);
    script.push_discard();
    script.push_record(numbered_call(1));
    let mut drain = EventDrain::over(StagedEvents::with_caps(script, 1024, 1024 * 1024));
    assert_eq!(drain.discarded(), 0);
    let outcome = drain.source_mut().stage(10, None);
    assert_eq!(outcome.staged, 3);
    assert!(!outcome.saturated);
    // The discard crossed into the queue but surfaces only when its
    // position is consumed, preserving poll-time loss accounting.
    assert_eq!(drain.discarded(), 0);
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert_eq!(seen, vec![0, 1]);
    assert!(!backlog);
    assert_eq!(drain.discarded(), 1);
}

/// Runs one root-tail reduction to its end on any drain, returning
/// the outcome and the reduced timestamps. Shared by the bare-ring
/// oracle and its staging-queue twin.
fn root_tail_to_end<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    domain: EventsDomain,
) -> (Result<RootTailProgress, String>, Vec<u64>) {
    let mut tail = OwnedRootTail::new(
        crate::run::OriginalRootExit::test_reaped(domain),
        std::time::Instant::now() + std::time::Duration::from_secs(1),
    );
    drain.begin_root_tail(&mut tail).unwrap();
    let mut seen = Vec::new();
    let progress = drain
        .poll_root_tail(&mut tail, LIVE_POLL_QUANTUM, |event| {
            seen.push(event.ts_ns);
            Ok(())
        })
        .map_err(|error| format!("{error:#}"));
    (progress, seen)
}

/// One unbounded terminal poll plus its completion verdict: the seen
/// timestamps, backlog flag, head-pending flag, discarded total, and
/// whether the consumer reached the producer.
fn terminal_tuple<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
) -> (Vec<u64>, bool, bool, u64, bool) {
    let mut seen = Vec::new();
    let backlog = drain.poll(None, |event| {
        seen.push(event.ts_ns);
        ControlFlow::Continue(())
    });
    let positions = drain.source.positions();
    let drained = positions.consumer == positions.producer;
    (
        seen,
        backlog,
        events_head_pending(drain),
        drain.discarded(),
        drained,
    )
}

/// One bounded drain to `stop`: the seen timestamps, post-Q and
/// backlog flags, the resulting consumer, and the discarded total.
fn bounded_to_stop<S: BoundedRecordSource>(
    drain: &mut EventDrain<S>,
    stop: usize,
) -> (Vec<u64>, bool, bool, usize, u64) {
    let mut seen = Vec::new();
    let (post_q, backlog) = poll_events_to_position(drain, stop, None, |event| {
        seen.push(event.ts_ns);
        ControlFlow::Continue(())
    })
    .unwrap();
    (
        seen,
        post_q,
        backlog,
        drain.source.consumer(),
        drain.discarded(),
    )
}

/// One scripted call followed by a trailing kernel discard: Aya's
/// reader skips the discard and returns no record, after moving its
/// cursor past it. Every twin below drives this shape.
fn trailing_discard_script(extra_bound: usize) -> ScriptedRecords {
    let mut script = ScriptedRecords::records([numbered_call(0)], 2 + extra_bound);
    script.push_discard();
    script
}

#[test]
fn staged_trailing_discard_root_tail_reaches_like_bare() {
    let mut bare = EventDrain::over_domain(
        trailing_discard_script(0),
        EventsDomain::test_standin(0xd1ca),
    );
    let (bare_progress, bare_seen) =
        root_tail_to_end(&mut bare, EventsDomain::test_standin(0xd1ca));
    assert_eq!(bare_progress, Ok(RootTailProgress::Reached));
    assert_eq!(bare_seen, vec![0]);
    assert_eq!(bare.discarded(), 1);

    let mut queued = EventDrain::over_domain(
        StagedEvents::with_caps(trailing_discard_script(0), 1024, 1024 * 1024),
        EventsDomain::test_standin(0xd1ca),
    );
    let (queued_progress, queued_seen) =
        root_tail_to_end(&mut queued, EventsDomain::test_standin(0xd1ca));
    assert_eq!(queued_progress, bare_progress);
    assert_eq!(queued_seen, bare_seen);
    assert_eq!(queued.discarded(), bare.discarded());
}

#[test]
fn staged_trailing_discard_terminal_poll_matches_bare() {
    let mut bare = EventDrain::over(trailing_discard_script(0));
    let bare_tuple = terminal_tuple(&mut bare);
    assert_eq!(bare_tuple, (vec![0], false, false, 1, true));
    let mut queued = EventDrain::over(StagedEvents::with_caps(
        trailing_discard_script(0),
        1024,
        1024 * 1024,
    ));
    assert_eq!(terminal_tuple(&mut queued), bare_tuple);
}

#[test]
fn staged_trailing_discard_bounded_drain_direct_matches_bare() {
    let mut bare = EventDrain::over(trailing_discard_script(0));
    let bare_outcome = bounded_to_stop(&mut bare, 16);
    assert_eq!(bare_outcome, (vec![0], false, false, 16, 1));
    let mut queued = EventDrain::over(StagedEvents::with_caps(
        trailing_discard_script(0),
        1024,
        1024 * 1024,
    ));
    assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
}

#[test]
fn staged_trailing_discard_bounded_drain_after_staging_matches_bare() {
    let mut bare = EventDrain::over(trailing_discard_script(0));
    let bare_outcome = bounded_to_stop(&mut bare, 16);
    assert_eq!(bare_outcome, (vec![0], false, false, 16, 1));
    let mut queued = EventDrain::over(StagedEvents::with_caps(
        trailing_discard_script(0),
        1024,
        1024 * 1024,
    ));
    let outcome = queued.source_mut().stage(100, Some(16));
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 2,
            saturated: false
        }
    );
    assert_eq!(queued.source_mut().inner_mut().remaining(), 0);
    assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
}

#[test]
fn staged_trailing_discard_live_then_more_records_matches_bare() {
    let mut bare = EventDrain::over(trailing_discard_script(1));
    let bare_first = terminal_tuple(&mut bare);
    assert_eq!(bare_first, (vec![0], false, false, 1, true));
    bare.source_mut().push_record(numbered_call(1));
    let bare_second = terminal_tuple(&mut bare);
    assert_eq!(bare_second, (vec![1], false, false, 1, true));

    let mut queued = EventDrain::over(StagedEvents::with_caps(
        trailing_discard_script(1),
        1024,
        1024 * 1024,
    ));
    queued.source_mut().stage(10, None);
    assert_eq!(terminal_tuple(&mut queued), bare_first);
    queued
        .source_mut()
        .inner_mut()
        .push_record(numbered_call(1));
    queued.source_mut().stage(10, None);
    assert_eq!(terminal_tuple(&mut queued), bare_second);
}

#[test]
fn staged_stop_never_pulls_past_q_with_trailing_discard() {
    // A post-Q record already sits on the ring past the discard that
    // ends at the stop: staging must leave it there, and the bounded
    // read must still flag it post-Q.
    fn script() -> ScriptedRecords {
        let mut script = ScriptedRecords::records([numbered_call(0)], 3);
        script.push_discard();
        script.push_record(numbered_call(1));
        script
    }
    let mut bare = EventDrain::over(script());
    let bare_outcome = bounded_to_stop(&mut bare, 16);
    assert_eq!(bare_outcome, (vec![0], true, false, 16, 1));
    assert_eq!(bare.source_mut().remaining(), 1);

    let mut queued = EventDrain::over(StagedEvents::with_caps(script(), 1024, 1024 * 1024));
    let outcome = queued.source_mut().stage(100, Some(16));
    assert_eq!(
        outcome,
        EventsStageOutcome {
            staged: 2,
            saturated: false
        }
    );
    assert_eq!(queued.source_mut().inner_mut().remaining(), 1);
    assert_eq!(bounded_to_stop(&mut queued, 16), bare_outcome);
    assert_eq!(queued.source_mut().inner_mut().remaining(), 1);
}

#[test]
fn staged_stop_below_staged_span_refuses_split_record() {
    // Ring [call, discard, call] staged with no stop, then read up
    // to 16: the stop sits below the staged span, so the queue
    // refuses loudly instead of stopping early at 8 like before.
    let make_script = || {
        let mut script = ScriptedRecords::records([numbered_call(0)], 3);
        script.push_discard();
        script.push_record(numbered_call(1));
        script
    };
    let mut queued = EventDrain::over(StagedEvents::with_caps(make_script(), 1024, 1024 * 1024));
    queued.source_mut().stage(100, None);
    let consumer = queued.source.consumer();
    let staged = queued.source_mut().staged_len();
    let discarded = queued.discarded();
    assert!(queued.source_mut().bounded_record(16).is_err());
    // The refusal changed nothing: the queue still holds the
    // staged span and the loss count is untouched.
    assert_eq!(queued.source.consumer(), consumer);
    assert_eq!(queued.source_mut().staged_len(), staged);
    assert_eq!(queued.discarded(), discarded);
    // A stop at the staged span reads exactly like the bare ring.
    let mut bare = EventDrain::over(make_script());
    assert_eq!(
        bounded_to_stop(&mut queued, 24),
        bounded_to_stop(&mut bare, 24)
    );
}

#[test]
fn staged_stop_below_staged_span_refuses_trailing_discards() {
    // Ring [call, discard, discard] staged with no stop, then read
    // up to 16: the stop sits below the staged span, so the queue
    // refuses loudly instead of overshooting to 24 like before.
    let make_script = || {
        let mut script = ScriptedRecords::records([numbered_call(0)], 3);
        script.push_discard();
        script.push_discard();
        script
    };
    let mut queued = EventDrain::over(StagedEvents::with_caps(make_script(), 1024, 1024 * 1024));
    queued.source_mut().stage(100, None);
    let consumer = queued.source.consumer();
    let staged = queued.source_mut().staged_len();
    let discarded = queued.discarded();
    assert!(queued.source_mut().bounded_record(16).is_err());
    // The refusal changed nothing: the queue still holds the
    // staged span and the loss count is untouched.
    assert_eq!(queued.source.consumer(), consumer);
    assert_eq!(queued.source_mut().staged_len(), staged);
    assert_eq!(queued.discarded(), discarded);
    // A stop at the staged span reads exactly like the bare ring.
    let mut bare = EventDrain::over(make_script());
    assert_eq!(
        bounded_to_stop(&mut queued, 24),
        bounded_to_stop(&mut bare, 24)
    );
}

/// Aya's skip-then-refuse shape: the reader skips one kernel
/// discard (cursor and loss count move) and then refuses the
/// record (`RecordCrossesBoundary`).
struct SkipThenRefuseRecords {
    consumer: usize,
    discarded: u64,
}

impl RecordSource for SkipThenRefuseRecords {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        None::<Vec<u8>>
    }
    fn discarded(&self) -> u64 {
        self.discarded
    }
}

impl BoundedRecordSource for SkipThenRefuseRecords {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.consumer,
            producer: self.consumer,
            capacity: 4096,
        }
    }
    fn consumer(&self) -> usize {
        self.consumer
    }
    fn bounded_record(
        &mut self,
        _stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        self.consumer += 8;
        self.discarded += 1;
        Err::<BoundedRecord<Vec<u8>>, _>(anyhow::anyhow!("record crosses the stop boundary"))
    }
}

#[test]
fn staged_inner_refusal_resyncs_cursor_and_loss() {
    // The queue is empty, so the read goes straight to the inner
    // source; it skips one discard and then refuses. The refusal
    // propagates, and the cursor and the loss count resync exactly
    // as a served read does.
    let mut drain = EventDrain::over(StagedEvents::with_caps(
        SkipThenRefuseRecords {
            consumer: 0,
            discarded: 0,
        },
        1024,
        1024 * 1024,
    ));
    assert!(drain.source_mut().bounded_record(16).is_err());
    assert_eq!(drain.source.consumer(), 8);
    assert_eq!(drain.source.positions().consumer, 8);
    assert_eq!(drain.discarded(), 1);
}

#[test]
fn staged_events_count_malformed_at_decode() {
    let pushed = vec![vec![0u8; 10], numbered_call(7)];
    let mut drain = staged_script(pushed, 2, 1024, 1024 * 1024);
    // Raw bytes stage without decoding; the short record counts
    // malformed only when a consumer decodes it.
    let outcome = drain.source_mut().stage(10, None);
    assert_eq!(outcome.staged, 2);
    assert_eq!(drain.malformed(), 0);
    let (seen, backlog) = polled_ts_ns(&mut drain);
    assert_eq!(seen, vec![7]);
    assert!(!backlog);
    assert_eq!(drain.malformed(), 1);
}

#[test]
fn unstaged_composite_matches_bare_ring() {
    let pushed: Vec<Vec<u8>> = (0..16).map(numbered_call).collect();
    let mut bare = EventDrain::over(ScriptedRecords::records(pushed.clone(), 16));
    let mut staged = staged_script(pushed, 16, 1024, 1024 * 1024);
    let mut bare_seen = Vec::new();
    let bare_backlog = bare.poll(None, |event| {
        bare_seen.push(event.ts_ns);
        ControlFlow::Continue(())
    });
    let (staged_seen, staged_backlog) = polled_ts_ns(&mut staged);
    assert_eq!((staged_seen, staged_backlog), (bare_seen, bare_backlog));
    assert_eq!(staged.malformed(), bare.malformed());
    assert_eq!(staged.discarded(), bare.discarded());
}

#[test]
fn events_stage_bounds_derive_from_existing_pools() {
    assert_eq!(EVENTS_STAGE_ENTRIES, 131_072);
    assert_eq!(EVENTS_STAGE_ENTRIES, 32 * LIVE_POLL_QUANTUM);
    assert_eq!(EVENTS_STAGE_BYTES, 48 * 1024 * 1024);
    assert!(EVENTS_STAGE_BYTES >= p11scope_ebpf_common::JOINT_RING_BYTES as usize);
}

#[test]
fn object_producer_decoded_envelope_carries_validated_tail() {
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_CREATE, OBJECT_CALL_BYTES, OBJECT_CALL_VERSION, OBJECT_LAYOUT_LP64,
        OBJECT_TAIL_BYTES, publish_object_descriptors,
    };
    let table = publish_object_descriptors();
    let base_record = |kind: u32, root_affiliation: u64| EventRecord {
        event: Event {
            event_type: kind,
            root_affiliation,
            ..Default::default()
        },
        continuity: Default::default(),
    };
    fn put(buf: &mut [u8], offset: usize, bytes: &[u8]) {
        buf[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    // Valid Create tail, encoded byte by byte: version 1, 240 bytes,
    // index 21 (C_CreateObject), LP64, one value result.
    let mut tail = [0u8; OBJECT_TAIL_BYTES];
    put(&mut tail, 0, &OBJECT_CALL_VERSION.to_le_bytes());
    put(&mut tail, 2, &OBJECT_CALL_BYTES.to_le_bytes());
    put(&mut tail, 4, &21u32.to_le_bytes());
    tail[12] = OBJECT_LAYOUT_LP64;
    tail[13] = OBJECT_ACTION_CREATE;
    put(&mut tail, 32, &0x1234u64.to_le_bytes());
    tail[114] = 1;

    // Ordinary form: CALL and lifecycle decode without a tail.
    let call = record_bytes(&base_record(event_type::CALL, 0));
    let decoded = decode_object_record(&call, &table).expect("ordinary CALL decodes");
    assert_eq!(decoded.base.event.event_type, event_type::CALL);
    assert!(decoded.object.is_none());
    let fork = record_bytes(&base_record(event_type::FORK, 1));
    let decoded = decode_object_record(&fork, &table).expect("lifecycle decodes");
    assert!(decoded.object.is_none());
    assert!(
        decode_object_record(&record_bytes(&base_record(event_type::CALL, 2)), &table).is_none()
    );
    assert!(decode_object_record(&[0u8; 367], &table).is_none());
    assert!(decode_object_record(&[0u8; 369], &table).is_none());

    // Extended form is CALL-only and returns the exact tail.
    let mut extended = record_bytes(&base_record(event_type::CALL, 0));
    extended.extend_from_slice(&tail);
    let decoded = decode_object_record(&extended, &table).expect("extended CALL decodes");
    assert_eq!(decoded.base.event.event_type, event_type::CALL);
    let object = decoded.object.expect("validated tail rides along");
    assert_eq!(object.tail_bytes(), &tail);
    assert_eq!(object.descriptor_index(), 21);
    assert_eq!(object.action(), OBJECT_ACTION_CREATE);
    assert_eq!(object.layout(), OBJECT_LAYOUT_LP64);

    let mut forked = record_bytes(&base_record(event_type::FORK, 0));
    forked.extend_from_slice(&tail);
    assert!(decode_object_record(&forked, &table).is_none());
    let mut zeroed = record_bytes(&base_record(event_type::CALL, 0));
    zeroed.extend_from_slice(&[0u8; OBJECT_TAIL_BYTES]);
    assert!(decode_object_record(&zeroed, &table).is_none());
    let mut unaffiliated = record_bytes(&base_record(event_type::CALL, 2));
    unaffiliated.extend_from_slice(&tail);
    assert!(decode_object_record(&unaffiliated, &table).is_none());
    assert!(decode_object_record(&[0u8; 607], &table).is_none());
    assert!(decode_object_record(&[0u8; 609], &table).is_none());

    // Production decoding stays 368-only until the transport handoff.
    assert!(decode_record(&extended).is_none());
    assert!(decode(&extended).is_none());
}

fn ordinary_object_transport_record(slot: u32) -> Vec<u8> {
    let mut bytes = event_bytes(&Event {
        event_type: event_type::CALL,
        slot,
        rv: 7,
        duration_ns: 91,
        ..Default::default()
    });
    let mut tail = [0u8; 240];
    tail[..2].copy_from_slice(&1u16.to_le_bytes());
    tail[2..4].copy_from_slice(&240u16.to_le_bytes());
    tail[4..8].copy_from_slice(&21u32.to_le_bytes());
    tail[12] = 1; // LP64
    tail[13] = 1; // C_CreateObject
    tail[32..40].copy_from_slice(&0x1234u64.to_le_bytes());
    tail[114] = 1; // result handle VALUE
    bytes.extend_from_slice(&tail);
    bytes
}

#[test]
fn refused_object_base_output_keeps_one_exact_ordinary_record() {
    use p11scope_ebpf_common::object_flow::{
        RefusedBaseOutcome, continuity_joins, preserve_refused_base,
    };
    use p11scope_ebpf_common::{InstanceContinuity, InstanceStamp, instance};
    use std::cell::Cell;
    let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let stamp = InstanceStamp {
        epoch: 7,
        global: 9,
        fault: 11,
        file_slot_plus1: 3,
        flags: instance::STAMP_VALID,
    };
    let mut straddled = stamp;
    straddled.epoch += 1;
    let mut faulted = stamp;
    faulted.flags |= instance::STAMP_LOCAL_FAULT;
    for (entry_stamp, return_stamp) in [
        (InstanceStamp::default(), stamp),
        (stamp, straddled),
        (faulted, faulted),
    ] {
        let base = EventRecord {
            event: Event {
                event_type: event_type::CALL,
                slot: 12,
                ts_ns: 800,
                duration_ns: 91,
                rv: 7,
                ..Default::default()
            },
            continuity: InstanceContinuity {
                entry_ip: 0x1234,
                entry_stamp,
                return_stamp,
            },
        };
        assert!(!continuity_joins(&base.continuity));
        let original_prefix = record_bytes(&base);
        for (retired, output_ok, expected) in [
            (true, true, RefusedBaseOutcome::Emitted),
            (true, false, RefusedBaseOutcome::OutputFailed),
            (false, true, RefusedBaseOutcome::RetirementFailed),
            (false, false, RefusedBaseOutcome::RetirementFailed),
        ] {
            let stage = Cell::new(0);
            let mut delivered = Vec::new();
            let outcome = preserve_refused_base(
                || {
                    assert_eq!(stage.replace(1), 0);
                    retired
                },
                || assert_eq!(stage.replace(2), 1),
                || {
                    assert_eq!(stage.replace(3), 2);
                    if output_ok {
                        // Aya output copies the exact borrowed EventRecord,
                        // never the uninitialized 240-byte object suffix.
                        delivered.push(record_bytes(&base));
                    }
                    output_ok
                },
            );
            assert_eq!(outcome, expected);
            assert_eq!(stage.get(), if retired { 3 } else { 2 });
            assert_eq!(delivered.len(), usize::from(retired && output_ok));
            for bytes in delivered {
                assert_eq!(bytes.len(), 368);
                assert_eq!(bytes, original_prefix);
                let decoded = decode_object_record(&bytes, &rows).unwrap();
                assert_eq!(record_bytes(&decoded.base), original_prefix);
                assert!(!continuity_joins(&decoded.base.continuity));
                assert!(decoded.object.is_none());
                assert!(decoded.joint_resource.is_none());
            }
        }
        let mut unfilled_object = original_prefix;
        unfilled_object.extend_from_slice(&[0u8; OBJECT_TAIL_BYTES]);
        assert_eq!(unfilled_object.len(), 608);
        assert!(decode_object_record(&unfilled_object, &rows).is_none());
    }
    // Healthy extended transport still carries a validated tail once;
    // preserving refused bases never changes the atomic 608-byte decoder.
    let mut healthy = ordinary_object_transport_record(12);
    let healthy_base = EventRecord {
        event: Event {
            event_type: event_type::CALL,
            slot: 12,
            ..Default::default()
        },
        continuity: InstanceContinuity {
            entry_ip: 0x1234,
            entry_stamp: stamp,
            return_stamp: stamp,
        },
    };
    healthy[..368].copy_from_slice(&record_bytes(&healthy_base));
    let decoded = decode_object_record(&healthy, &rows).unwrap();
    assert!(continuity_joins(&decoded.base.continuity));
    assert!(decoded.object.is_some());
    assert!(decoded.joint_resource.is_none());
    assert_eq!(healthy.len(), 608);
}
