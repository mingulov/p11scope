
fn seal_pending_across_stop_incomplete(mixed: bool) {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let pristine = {
        let owner = fixture.scene.real.scene.coordinator.joint_capture();
        (
            owner.adapter().invocation_claims_for_test(),
            owner.adapter().retained_starts_for_test(),
        )
    };
    if mixed {
        fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
        fixture.push_admitted_without_end(fixture._child.id(), "C_SignInit", 2);
    } else {
        fixture.push_two_without_end("C_SignInit", 2);
    }
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let before = fixture.feeds();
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
    {
        let owner = fixture.scene.real.scene.coordinator.joint_capture();
        assert_eq!(
            owner.adapter().invocation_claims_for_test(),
            pristine.0,
            "stop-loss consumes its claims"
        );
        assert_eq!(
            owner.adapter().retained_starts_for_test(),
            pristine.1,
            "stop-loss consumes its open entries"
        );
    }
    let feeds = fixture.feeds();
    assert_eq!(feeds.len(), 2);
    assert!(
        feeds
            .iter()
            .all(|feed| feed.staged == 0 && feed.fallback && !feed.degraded),
        "both feeds fall back with nothing left staged (a clean stop never degrades)"
    );
    let self_caller = fixture
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(std::process::id())
        .expect("self pid admitted");
    for feed in &feeds {
        let was = before
            .iter()
            .find(|old| old.id == feed.id)
            .expect("feed persists across the stop frame");
        let incomplete = !mixed || feed.caller != self_caller;
        assert_eq!(
            feed.reduced - was.reduced,
            u64::from(!incomplete),
            "only the complete consumer replays (incomplete never attributes)"
        );
        assert_eq!(
            feed.disposed - was.disposed,
            u64::from(incomplete),
            "only the incomplete consumer disposes its head as loss"
        );
    }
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

// Round r4 (B3): `joint_stop_loss_non_stop_refusals_keep_pre_r3_path`
// replaces the r3 exhausted twin: only a Stopped take runs the
// stop-loss arms, so AuthorityExhausted and CoverageFailed refuse
// incomplete entries with nothing disposed.

/// Round r3 (D1 interaction): a replay-resource failure striking an
/// incomplete fallback disposes exactly once (single pop, single
/// count): the resource and stop-loss flags share one dispose arm,
/// never double-counting, and the gap still names the single lost
/// call.
#[test]
fn joint_seal_pending_across_stop_disposes_incomplete_once_under_resource_failure() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two_without_end("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .inject_replay_resource_failure_for_test();
    let before = fixture.feeds();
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
    let mut completed = false;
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
            let _ = frame.seal_next(&mut ports, &mut takes, &fault);
            if frame.deliver_next(&mut ports) == Ok(QuantumSealProgress::Complete) {
                completed = true;
                break;
            }
        }
    }
    drop(takes);
    assert!(completed, "resource failure still completes the fallback");
    let feeds = fixture.feeds();
    assert_eq!(feeds.len(), 2);
    for feed in &feeds {
        let was = before
            .iter()
            .find(|old| old.id == feed.id)
            .expect("feed persists across the stop frame");
        assert_eq!(
            feed.reduced - was.reduced,
            0,
            "incomplete heads never replay, even under resource failure"
        );
        assert_eq!(
            feed.disposed - was.disposed,
            1,
            "each incomplete head disposes exactly once"
        );
    }
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };
    let registry = fixture.scene.real.scene.coordinator.registry();
    let ended = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect::<Vec<_>>();
    assert_eq!(ended.len(), 2, "one capture-ended gap per feed");
    for gap in &ended {
        assert_eq!(
            gap.reason,
            capture_ended_reason(BirthObservationRefusal::Stopped, 1),
            "each gap counts its single lost call"
        );
    }
}

/// Round r3 (D1 resume): the stop-loss verification records and
/// dispose flag survive budgeted slices. Five incomplete calls per
/// feed exceed one slice, so completing with identical gaps and
/// counts proves resumption across real slices; the unbounded
/// delivery takes two iterations, so exceeding that proves it.
#[test]
fn joint_seal_pending_across_stop_falls_back_incomplete_bounded_slices() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    for sequence in 2..7 {
        fixture.push_two_without_end("C_SignInit", sequence);
    }
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(10, 10, &fault);
    let before = fixture.feeds();
    let h0 = fixture.scene.real.h0.clone();
    let _ = h0.0.borrow_mut().capture.stop();
    let mut takes = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let mut completed = false;
    let mut iterations = 0u32;
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        // Seal unbounded (takes are atomic); deliver a bounded
        // slice, refilled every iteration.
        for _ in 0..512 {
            iterations += 1;
            let _ = frame.seal_next(&mut ports, &mut takes, &fault);
            let mut work = 8usize;
            let mut diagnosis =
                crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
            if frame.deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
                == Ok(QuantumSealProgress::Complete)
            {
                completed = true;
                break;
            }
        }
    }
    drop(takes);
    assert!(completed, "bounded slices still complete the fallback");
    assert!(
        iterations > 2,
        "bounded delivery actually slices (took {iterations} iterations)"
    );
    let feeds = fixture.feeds();
    assert_eq!(feeds.len(), 2);
    for feed in &feeds {
        let was = before
            .iter()
            .find(|old| old.id == feed.id)
            .expect("feed persists across the stop frame");
        assert_eq!(feed.staged, 0, "nothing left staged");
        assert_eq!(
            feed.reduced - was.reduced,
            0,
            "incomplete heads never replay"
        );
        assert_eq!(
            feed.disposed - was.disposed,
            5,
            "each incomplete head disposes once"
        );
    }
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };
    let registry = fixture.scene.real.scene.coordinator.registry();
    let ended = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect::<Vec<_>>();
    assert_eq!(ended.len(), 2, "one capture-ended gap per feed");
    for gap in &ended {
        assert_eq!(
            gap.reason,
            capture_ended_reason(BirthObservationRefusal::Stopped, 5),
            "each gap counts its five lost calls"
        );
    }
}

/// Round r4 (B1): one table row per stop-loss predicate of the
/// `completed_fallback_original` family (S0, S0a, S0b) and the
/// incomplete twin. Loss rows publish the frame with exact
/// (slot, instance, count); custody rows refuse with no state change.
/// Each row's mutant flips its predicate arm back and must fail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R4Push {
    Complete,
    Endless,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R4Takes {
    /// Stop the capture; native takes hit Stopped (keys die at stop).
    StoppedCapture,
    /// Scripted Stopped takes without stopping (keys stay live).
    ScriptedStopped,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R4Corrupt {
    None,
    EndPastFrontier,
    BeginPastFrontier,
    Abandon,
    Corroborated,
    RawNone,
    MultiClaim,
    TwoKeys,
    OriginWrong,
    EntryStamp,
    TsShift,
    DurationShift,
    LedgerBreak,
    FloorDrop,
    ClaimRv,
    ImageForeign,
    S1Only,
    HeadNoNative,
    OpenDropped,
    OpenDroppedHeadless,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R4Unclaimed {
    None,
    ForgeStale,
    ForgeStaleForeign,
    SiblingKey,
    ShiftBegin,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum R4Expect {
    Loss { replayed: u64, disposed: u64 },
    Refuse,
}

struct R4Row {
    name: &'static str,
    push: R4Push,
    begin_only: bool,
    takes: R4Takes,
    corrupt: R4Corrupt,
    unclaimed: R4Unclaimed,
    expect: R4Expect,
    leftover_claims: usize,
    unattributed_rows: usize,
}
