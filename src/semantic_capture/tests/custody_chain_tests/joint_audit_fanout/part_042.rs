
#[test]
fn joint_later_fault_precharges_newly_sealed_objects_before_mutation() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    for (index, target) in targets.iter().enumerate() {
        let pid = fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(target.caller())
            .unwrap()
            .pin()
            .pid();
        fixture.push_distinct_create(pid, 2, 0x5000 + index as u64);
    }
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::LocalPending)
        );
    }
    let grown = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    assert_eq!(
        grown.objects.len(),
        before.objects.len() + 1,
        "first seal genuinely creates a new retained view"
    );
    let new_id = grown
        .objects
        .iter()
        .find(|object| !before.objects.iter().any(|old| old.id == object.id))
        .unwrap()
        .id;
    assert_eq!(grown.object(new_id).unwrap().lifetime, Lifetime::Live);
    let snapshot = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    let hold = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    let reads = fault.reads.get();
    fault.epoch.set(1);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert!(matches!(
            frame.seal_next(&mut ports, &mut births, &fault),
            Err(RawQuantumRefusal::Resource(_))
        ));
    }
    assert_eq!(
        fault.reads.get(),
        reads,
        "post-growth retained failure capacity is prepaid before audit/fault mutation"
    );
    assert_eq!(
        births.seen.len(),
        1,
        "capacity refusal does not select or reread a birth"
    );
    assert!(frame.failure_for_test().is_none());
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project()
            .object(new_id)
            .unwrap()
            .lifetime,
        Lifetime::Live
    );
    drop(hold);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
    }
    assert!(
        frame.failure_for_test().is_none(),
        "the later fault absorbs; no failure is recorded"
    );
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(
        (
            diagnosis.audit_fault_absorbed_chain,
            diagnosis.audit_fault_absorbed_reread,
            diagnosis.void_audit
        ),
        (0, 1, 0),
        "the later fault absorbs as reread without voiding"
    );
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
        assert_eq!(
            frame.seal_next(&mut ports, &mut NoFrameBirths, &fault),
            Ok(QuantumSealProgress::Complete)
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete)
        );
    }
    assert!(frame.failure_for_test().is_none());
    drop(births);
    let feeds = fixture.feeds();
    assert!(
        feeds
            .iter()
            .all(|feed| !feed.fallback && !feed.degraded && feed.staged == 0),
        "the absorb leaves both feeds Joint with nothing staged"
    );
    assert_eq!(
        feeds
            .iter()
            .find(|feed| feed.id == targets[0].id())
            .unwrap()
            .reduced,
        2,
        "already delivered success stands with nothing to replay or dispose"
    );
    assert_eq!(
        feeds
            .iter()
            .find(|feed| feed.id == targets[1].id())
            .unwrap()
            .disposed,
        0
    );
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame
        .finish_frame(&mut ports)
        .unwrap_or_else(|(_, reason)| panic!("absorbed quantum finishes for both: {reason:?}"));
}

#[test]
fn joint_frame_preflight_keeps_targets_and_birth_selection_on_retry() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let identity = frame.identity();
    let frontier = frame.frontier();
    let before = fixture.feeds();
    let foreign = SessionDrainProducers::test_pair(
        fixture.scene.producers.native_domain(),
        EventsDomain::test_standin(fixture.scene.producers.events_id()),
    );
    assert!(
        matches!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&foreign),
            Err(RawQuantumRefusal::ForeignCapture)
        ),
        "equal numeric map id cannot lend the retained Session port"
    );
    let snapshot = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    let hold = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert!(matches!(
            frame.bind_targets(&ports),
            Err(RawQuantumRefusal::Resource(_))
        ));
    }
    assert_eq!(fixture.feeds(), before);
    assert!(frame.identity() == identity);
    assert_eq!(frame.frontier(), frontier);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        snapshot.limit_bytes,
        "refused target acquisition refunds its own attempt"
    );
    drop(hold);
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    let h0 = fixture.scene.real.h0.clone();
    let mut births = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let snapshot = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    let hold = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    let reads = fault.reads.get();
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert!(matches!(
            frame.seal_next(&mut ports, &mut births, &fault),
            Err(RawQuantumRefusal::Resource(_))
        ));
    }
    assert_eq!(fault.reads.get(), reads);
    assert!(births.seen.is_empty());
    drop(hold);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(targets.len(), 2);
        for (index, target) in targets.iter().enumerate() {
            assert_eq!(
                frame.seal_next(&mut ports, &mut births, &fault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(
                births.seen[index].0,
                target.id(),
                "a refused attempt cannot advance the typed subject"
            );
            assert_eq!(
                frame.deliver_next(&mut ports),
                Ok(if index == 0 {
                    QuantumSealProgress::LocalPending
                } else {
                    QuantumSealProgress::Complete
                })
            );
        }
        frame
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("same originals retry after refund: {reason:?}"));
    }
    drop(births);
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.reduced == 2 && feed.staged == 0 && !feed.fallback && !feed.degraded)
    );
}

/// A process that cannot be read in time for its seal waits behind the
/// others, and after a fixed number of reads its key history ends with a
/// named loss. It never stalls the frame.
#[test]
fn a_process_that_is_never_read_in_time_holds_up_no_other_seal() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let h0 = fixture.scene.real.h0.clone();
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let mut takes = CutTakesOf {
        inner: NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        },
        slow: None,
        cuts: 0,
    };
    let mut served_after = None;
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 200, "the frame never ends");
        frame.seal_next(&mut ports, &mut takes, &fault).unwrap();
        if !takes.inner.seen.is_empty() {
            served_after.get_or_insert(takes.cuts);
        }
        if frame.deliver_next(&mut ports).unwrap() == QuantumSealProgress::Complete {
            break;
        }
    }
    assert_eq!(served_after, Some(1), "the other one waits for one read");
    assert_eq!(takes.cuts, 9, "eight reads, and the one that ends it");
    drop(takes);
    let feeds = fixture.feeds();
    assert!(feeds.iter().all(|feed| feed.staged == 0));
    assert_eq!(feeds.iter().filter(|feed| feed.fallback).count(), 1);
    let registry = fixture.scene.real.scene.coordinator.registry();
    let rows = registry.calls_without_details_for_test();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1, 1);
}

/// A parked retry keeps a genuine later history loss: the frame
/// retries one contended take with both feeds staged, parks exactly
/// one consumer, absorbs a real fault move to pin the baseline, then
/// observes the regressed cell. The next seal records the fault loss
/// and delivery must serve the original loss route (invalidation plus
/// counted disposal), not the parked fallback override; the sibling
/// stays pending, then completes.
#[test]
fn joint_parked_retry_keeps_genuine_fault_loss() {
    use crate::semantics_objects::journal::JournalGap;
    use crate::semantics_objects::journal::joint_audit::ParkProgress;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    // Absorb a forward move first to pin the baseline past zero; the
    // regressed cell below then denies the absorb and voids.
    fault.epoch.set(1);
    let h0 = fixture.scene.real.h0.clone();
    let mut takes = FailTakeOnce {
        inner: NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        },
        fail: true,
    };
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut takes, &fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert!(
            takes.inner.seen.is_empty(),
            "the failed take reads no birth"
        );
        let recorded = frame
            .failure_for_test()
            .expect("the failed take records its failure");
        assert_eq!(recorded.gap, JournalGap::BootstrapMismatch);
        assert_eq!(
            recorded.take_failed,
            Some(BirthObservationRefusal::CurrentPartition),
            "the first seal fails on the contended take"
        );
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::LocalPending),
            "the contended take retries"
        );
    }
    drop(takes);
    let staged: Vec<usize> = fixture.feeds().iter().map(|feed| feed.staged).collect();
    assert_eq!(
        staged,
        vec![1, 1],
        "control: the retry keeps both feeds staged"
    );
    let disposed_before: Vec<u64> = fixture.feeds().iter().map(|feed| feed.disposed).collect();
    let mut budget = 64usize;
    assert_eq!(
        frame.park_stuck_consumers_bounded(&mut budget),
        ParkProgress::Done(1),
        "exactly one stuck consumer parks"
    );
    let states = frame.consumer_states_for_test();
    assert_eq!(states.len(), 2);
    assert_eq!(
        states.iter().filter(|state| state.3).count(),
        1,
        "exactly one consumer carries the park flag"
    );
    let parked_id = states.iter().find(|state| state.3).unwrap().0;
    let sibling_id = states.iter().find(|state| !state.3).unwrap().0;
    fault.epoch.set(0);
    let mut takes = FailTakeOnce {
        inner: NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        },
        fail: false,
    };
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.seal_next(&mut ports, &mut takes, &fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert!(
            takes.inner.seen.is_empty(),
            "the fault re-read fails the seal before any take"
        );
        let recorded = frame
            .failure_for_test()
            .expect("the fault move records its failure");
        assert_eq!(
            recorded.gap,
            JournalGap::FaultChanged,
            "the next seal records the genuine fault loss"
        );
        assert_eq!(
            frame
                .deliver_next(&mut ports)
                .expect("a parked consumer still delivers genuine loss"),
            QuantumSealProgress::LocalPending,
            "the loss delivers while the sibling pends"
        );
    }
    drop(takes);
    let states = frame.consumer_states_for_test();
    let parked = states.iter().find(|state| state.0 == parked_id).unwrap();
    let sibling = states.iter().find(|state| state.0 == sibling_id).unwrap();
    assert_eq!(parked.1, "LossDelivered");
    assert_eq!(sibling.1, "Pending");
    let feeds = fixture.feeds();
    let parked_feed = feeds.iter().find(|feed| feed.id == parked_id).unwrap();
    let sibling_feed = feeds.iter().find(|feed| feed.id == sibling_id).unwrap();
    let parked_before =
        disposed_before[feeds.iter().position(|feed| feed.id == parked_id).unwrap()];
    assert_eq!(parked_feed.staged, 0, "the loss consumes the parked feed");
    assert_eq!(
        parked_feed.disposed,
        parked_before + 1,
        "the loss counts its disposed head"
    );
    assert!(parked_feed.degraded, "the loss invalidates the parked feed");
    assert!(
        !parked_feed.fallback,
        "a genuine loss keeps its own route, not fallback"
    );
    assert_eq!(
        sibling_feed.staged, 1,
        "the sibling keeps its staged head while pending"
    );
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        assert_eq!(
            frame.deliver_next(&mut ports),
            Ok(QuantumSealProgress::Complete),
            "the sibling completes the frame"
        );
    }
    let states = frame.consumer_states_for_test();
    let sibling = states.iter().find(|state| state.0 == sibling_id).unwrap();
    assert_eq!(sibling.1, "LossDelivered");
}

/// Round 13 ruling 1 (stop-time seal stall): a seal still pending when
/// the capture stops can never take its birth evidence again, so the
/// refusal is final. Both consumers fall back at once (no retry), the
/// frame completes, and each feed's calls land in one named stop-loss
/// gap with its exact count. Before the fix the stopped capture's take
/// read as partition contention and every delivery retried forever
/// (the live s12b/s12c finish stall).
#[test]
fn joint_seal_pending_across_stop_falls_back_with_named_stop_loss() {
    seal_pending_across_stop(false);
}

/// The same stop, with the first fallback replay hitting a reducer
/// resource failure: that feed's head disposes instead of replaying,
/// and its capture-ended gap still counts it (`delivered_units`, never
/// replayed heads only).
#[test]
fn joint_seal_pending_across_stop_counts_disposed_heads() {
    seal_pending_across_stop(true);
}

fn seal_pending_across_stop(inject_resource_failure: bool) {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    if inject_resource_failure {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .inject_replay_resource_failure_for_test();
    }
    let h0 = fixture.scene.real.h0.clone();
    let _ = h0.0.borrow_mut().capture.stop();
    assert!(
        h0.0.borrow().capture.stop.stopped,
        "control: the capture is stopped"
    );
    let mut takes = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let mut steps = Vec::new();
    let mut first_take = None;
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        for _ in 0..16 {
            let sealed = frame.seal_next(&mut ports, &mut takes, &fault);
            if first_take.is_none() {
                first_take = Some(frame.failure_for_test().map(|failure| failure.take_failed));
            }
            let delivered = frame.deliver_next(&mut ports);
            let done = delivered == Ok(QuantumSealProgress::Complete);
            steps.push((sealed, delivered));
            if done {
                break;
            }
        }
    }
    drop(takes);
    assert_eq!(
        steps,
        vec![
            (
                Ok(QuantumSealProgress::DeliveryReady),
                Ok(QuantumSealProgress::LocalPending)
            ),
            (
                Ok(QuantumSealProgress::DeliveryReady),
                Ok(QuantumSealProgress::Complete)
            ),
        ],
        "each consumer falls back on its first visit; nothing retries"
    );
    let feeds = fixture.feeds();
    assert_eq!(feeds.len(), 2);
    assert!(
        feeds.iter().all(|feed| feed.staged == 0
            && feed.fallback
            && (inject_resource_failure || !feed.degraded)),
        "both feeds fall back with nothing left staged (a clean stop never degrades)"
    );
    assert_eq!(
        feeds.iter().map(|feed| feed.disposed).sum::<u64>(),
        u64::from(inject_resource_failure),
        "only the injected resource failure disposes a head"
    );
    assert_eq!(
        first_take,
        Some(Some(Some(BirthObservationRefusal::Stopped))),
        "the stopped capture refuses the take with its own final variant"
    );
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };
    assert_eq!(
        capture_ended_reason(BirthObservationRefusal::Stopped, 1),
        "the capture ended before the seal could take its birth evidence \
         (Stopped); fell back with counted loss (1 calls)",
        "control: the reason renders the refusal and the count"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let mut ended = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect::<Vec<_>>();
    ended.sort_by_key(|gap| gap.caller);
    let mut expected = feeds
        .iter()
        .map(|feed| crate::discovery::caller_registry::RegistryGap {
            caller: Some(feed.caller),
            module: None,
            pid: None,
            subject: CAPTURE_ENDED_SUBJECT.to_string(),
            // Pinned as text: the count must reach the rendered reason.
            reason: "the capture ended before the seal could take its birth \
                     evidence (Stopped); fell back with counted loss (1 calls)"
                .to_string(),
            budget: None,
            units: Some(1),
        })
        .collect::<Vec<_>>();
    expected.sort_by_key(|gap| gap.caller);
    assert_eq!(
        ended, expected,
        "one capture-ended gap per feed, each with its exact call count"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .cloned()
            .chain(registry.staged_gaps_for_test())
            .all(|gap| gap.subject
                != crate::semantics_objects::journal::joint_audit::FALLBACK_FENCED_SUBJECT),
        "a capture-ended close never names its calls twice"
    );
}

/// Round r3 (D1): a seal still pending when the capture stops, for
/// entries whose END never arrives (in flight at stop), falls back
/// at once with counted loss like a complete entry: no retry, the
/// frame completes, and each call lands in the named stop-loss gap
/// with its exact count. Incomplete heads dispose (never replay),
/// so nothing is silent and nothing is wrongly attributed. Before
/// the fix the fallback preflight refused DispositionMismatch (no
/// END to verify) and the live Finish abandoned. The admitted
/// calls stage through the ordinary path; only their journal END
/// is missing, exactly the live held-call shape.
#[test]
fn joint_seal_pending_across_stop_falls_back_incomplete_entries() {
    seal_pending_across_stop_incomplete(false);
}

/// The same stop with mixed consumers: one complete control plus
/// one in-flight entry on the same frame. Both fall back with
/// exact per-feed counts; the complete twin keeps its replay
/// shape while the incomplete head disposes.
#[test]
fn joint_seal_pending_across_stop_falls_back_mixed_complete_incomplete() {
    seal_pending_across_stop_incomplete(true);
}
