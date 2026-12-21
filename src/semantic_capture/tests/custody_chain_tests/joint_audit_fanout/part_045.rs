
#[test]
fn joint_stop_loss_custody_table_refuses_without_change() {
    use R4Corrupt as C;
    use R4Expect as E;
    use R4Push as P;
    use R4Takes as T;
    use R4Unclaimed as U;
    let rows = [
        // Custody: ledger staging link broken.
        R4Row {
            name: "ledger_break",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::LedgerBreak,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Custody: return fingerprint disagrees with the END event.
        R4Row {
            name: "fingerprint_break",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::DurationShift,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Custody wins over the BEGIN-ordinal trigger: shifting the
        // ordinal past the frontier also breaks the ledger link.
        R4Row {
            name: "begin_past_frontier_end",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::BeginPastFrontier,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Custody: open image disagrees with the key (staged entry).
        R4Row {
            name: "image_foreign",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::ImageForeign,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Custody: claim names another shape.
        R4Row {
            name: "claim_rv",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::ClaimRv,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // Custody: physical-return floor missing (consumption needs it).
        R4Row {
            name: "floor_drop",
            push: P::Complete,
            begin_only: false,
            takes: T::StoppedCapture,
            corrupt: C::FloorDrop,
            unclaimed: U::None,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
        // N3: stale claimed-but-unstaged open with a foreign image.
        R4Row {
            name: "stale_image_foreign",
            push: P::Complete,
            begin_only: true,
            takes: T::StoppedCapture,
            corrupt: C::None,
            unclaimed: U::ForgeStaleForeign,
            expect: E::Refuse,
            leftover_claims: 0,
            unattributed_rows: 0,
        },
    ];
    for row in &rows {
        eprintln!("stop-loss custody row: {}", row.name);
        drive_r4_stop_row(row);
    }
}

/// Round r4 (B4): plan, then apply. Each image holds an unclaimed
/// open (lower native, planned for disposal) followed by a stale
/// foreign-image open (higher native, refusing). The walk must only
/// classify: when the refusal lands, no state changes and no count
/// is lost. Before the fix the walk disposed the planned open
/// before validation finished.
#[test]
fn joint_stop_loss_refusal_applies_no_planned_disposal() {
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, STOP_LOSS_UNATTRIBUTED_SUBJECT,
    };
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    fixture.push_two_begin_only("C_SignInit", 3);
    fixture.push_two_begin_only("C_SignInit", 4);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let mut opens: Vec<(u64, u64, u64)> = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    opens.sort_by_key(|open| (open.2, open.0, open.1));
    assert_eq!(
        opens.len(),
        6,
        "control: staged plus two begin-only per feed"
    );
    let unclaimed: Vec<(u64, u64)> = opens.iter().skip(2).map(|open| (open.0, open.1)).collect();
    assert_eq!(unclaimed.len(), 4, "control: four begin-only opens");
    // Per image (per ticket): the lower native stays clean (planned),
    // the higher native forges stale with a foreign image (refusing).
    use std::collections::BTreeMap;
    let mut by_ticket: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for native in &unclaimed {
        by_ticket.entry(native.0).or_default().push(*native);
    }
    assert_eq!(by_ticket.len(), 2, "control: two images");
    let wrong_far = u64::MAX - 1;
    for natives in by_ticket.values() {
        assert_eq!(natives.len(), 2, "control: a pair per image");
        let mut pair = natives.clone();
        pair.sort();
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut();
        assert!(
            adapter.open_end_clock_for_test(pair[0]).is_none()
                && adapter.open_end_clock_for_test(pair[1]).is_none(),
            "control: the pair is begin-only",
        );
        assert!(
            adapter.forge_stale_claim_for_test(pair[1], u64::MAX)
                && adapter.replace_open_image_for_test(pair[1], (wrong_far, wrong_far - 1)),
            "control: the higher native refuses",
        );
    }
    let before = fixture.feeds();
    let seal_opens = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let seal_claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    // Live keys: scripted Stopped takes without stopping, so the
    // unclaimed arm would dispose before the fix.
    let mut takes = FailTakesAlways {
        refusal: BirthObservationRefusal::Stopped,
    };
    let mut first_err = None;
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
            if let Err(refusal) = frame.seal_next(&mut ports, &mut takes, &fault) {
                first_err = Some(refusal);
                break;
            }
            match frame.deliver_next(&mut ports) {
                Err(refusal) => {
                    first_err = Some(refusal);
                    break;
                }
                Ok(progress) => {
                    if progress == QuantumSealProgress::Complete {
                        break;
                    }
                }
            }
        }
    }
    assert_eq!(
        first_err,
        Some(RawQuantumRefusal::DispositionMismatch),
        "the custody check refuses the delivery",
    );
    let owner = fixture.scene.real.scene.coordinator.joint_capture();
    assert_eq!(
        owner.adapter().retained_starts_for_test(),
        seal_opens,
        "B4: a refusal changes no open entry (the planned disposal never applies)",
    );
    assert_eq!(
        owner.adapter().invocation_claims_for_test(),
        seal_claims,
        "B4: a refusal changes no claim",
    );
    let feeds = fixture.feeds();
    for feed in &feeds {
        let was = before
            .iter()
            .find(|old| old.id == feed.id)
            .expect("feed persists");
        assert_eq!(feed.staged, was.staged, "staged intact");
        assert_eq!(feed.disposed, was.disposed, "disposed intact");
    }
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert!(
        registry
            .gaps()
            .iter()
            .cloned()
            .chain(registry.staged_gaps_for_test())
            .all(|gap| gap.subject != CAPTURE_ENDED_SUBJECT
                && gap.subject != STOP_LOSS_UNATTRIBUTED_SUBJECT),
        "B4: a refusal counts no loss",
    );
}

/// Round r4 (B3): only a Stopped take runs the stop-loss
/// disposal/release arms. AuthorityExhausted and CoverageFailed keep
/// the pre-r3 completed-only path: incomplete entries refuse with
/// nothing disposed mid-run, while complete entries still fall back
/// and replay exactly as before.
#[test]
fn joint_stop_loss_non_stop_refusals_keep_pre_r3_path() {
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };
    for refusal in [
        BirthObservationRefusal::AuthorityExhausted,
        BirthObservationRefusal::CoverageFailed,
    ] {
        for endless in [false, true] {
            let mut fixture = CanonicalFanoutScene::prior_sealed();
            if endless {
                fixture.push_two_without_end("C_SignInit", 2);
            } else {
                fixture.push_two("C_SignInit", 2);
            }
            let fault = FrameFault::clean();
            let mut frame = fixture.audited(2, 2, &fault);
            let before = fixture.feeds();
            let seal_opens = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test();
            let seal_claims = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test();
            // No stop: keys stay live, proving mid-run behavior.
            let mut takes = FailTakesAlways { refusal };
            let mut steps = Vec::new();
            let mut first_err = None;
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
                    if let Err(refusal) = frame.seal_next(&mut ports, &mut takes, &fault) {
                        first_err = Some(refusal);
                        break;
                    }
                    match frame.deliver_next(&mut ports) {
                        Err(refusal) => {
                            first_err = Some(refusal);
                            break;
                        }
                        Ok(progress) => {
                            let done = progress == QuantumSealProgress::Complete;
                            steps.push(progress);
                            if done {
                                completed = true;
                                break;
                            }
                        }
                    }
                }
            }
            let feeds = fixture.feeds();
            let registry = fixture.scene.real.scene.coordinator.registry();
            let mut ended: Vec<_> = registry
                .gaps()
                .iter()
                .cloned()
                .chain(registry.staged_gaps_for_test())
                .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
                .collect();
            ended.sort_by_key(|gap| gap.caller);
            if endless {
                assert_eq!(
                    first_err,
                    Some(RawQuantumRefusal::DispositionMismatch),
                    "{refusal:?}: incomplete entries refuse without a stop",
                );
                let owner = fixture.scene.real.scene.coordinator.joint_capture();
                assert_eq!(
                    owner.adapter().retained_starts_for_test(),
                    seal_opens,
                    "{refusal:?}: B3: nothing is disposed mid-run (opens)",
                );
                assert_eq!(
                    owner.adapter().invocation_claims_for_test(),
                    seal_claims,
                    "{refusal:?}: B3: nothing is disposed mid-run (claims)",
                );
                for feed in &feeds {
                    let was = before
                        .iter()
                        .find(|old| old.id == feed.id)
                        .expect("feed persists");
                    assert_eq!(feed.staged, was.staged, "{refusal:?}: staged intact");
                    assert_eq!(feed.disposed, was.disposed, "{refusal:?}: disposed intact");
                }
                assert!(
                    ended.is_empty(),
                    "{refusal:?}: B3: a refusal counts no loss (got {ended:?})",
                );
            } else {
                assert_eq!(
                    first_err, None,
                    "{refusal:?}: complete entries fall back (got {first_err:?})",
                );
                assert!(completed, "{refusal:?}: the frame completes");
                assert_eq!(
                    steps,
                    vec![
                        QuantumSealProgress::LocalPending,
                        QuantumSealProgress::Complete,
                    ],
                    "{refusal:?}: each consumer falls back on its first visit",
                );
                for feed in &feeds {
                    let was = before
                        .iter()
                        .find(|old| old.id == feed.id)
                        .expect("feed persists");
                    assert_eq!(
                        feed.reduced - was.reduced,
                        1,
                        "{refusal:?}: the complete head replays",
                    );
                    assert_eq!(
                        feed.disposed - was.disposed,
                        0,
                        "{refusal:?}: nothing disposes",
                    );
                }
                let mut expected: Vec<_> = feeds
                    .iter()
                    .map(|feed| crate::discovery::caller_registry::RegistryGap {
                        caller: Some(feed.caller),
                        module: None,
                        pid: None,
                        subject: CAPTURE_ENDED_SUBJECT.to_string(),
                        reason: capture_ended_reason(refusal, 1),
                        budget: None,
                        units: Some(1),
                    })
                    .collect();
                expected.sort_by_key(|gap| gap.caller);
                assert_eq!(
                    ended, expected,
                    "{refusal:?}: the pre-r3 gap names its refusal and count",
                );
            }
        }
    }
}

/// Round r4 (N5, frame twin): a consumer that loses nothing gets no
/// capture-ended row. Only feed A stages a call; B falls back empty
/// and stays silent.
#[test]
fn joint_stop_loss_empty_consumer_gets_no_row() {
    use crate::semantics_objects::journal::joint_audit::{
        CAPTURE_ENDED_SUBJECT, capture_ended_reason,
    };
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(1, 1, &fault);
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
            frame.seal_next(&mut ports, &mut takes, &fault).unwrap();
            if frame.deliver_next(&mut ports) == Ok(QuantumSealProgress::Complete) {
                completed = true;
                break;
            }
        }
    }
    drop(takes);
    assert!(completed, "the frame completes");
    let feeds = fixture.feeds();
    assert_eq!(feeds.len(), 2, "two feeds");
    let registry = fixture.scene.real.scene.coordinator.registry();
    let ended: Vec<_> = registry
        .gaps()
        .iter()
        .cloned()
        .chain(registry.staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect();
    assert_eq!(ended.len(), 1, "only the losing consumer gets a row");
    assert_eq!(
        ended[0].reason,
        capture_ended_reason(BirthObservationRefusal::Stopped, 1),
        "the row counts its single call",
    );
    assert_eq!(ended[0].units, Some(1), "N1: the typed count");
    assert!(
        feeds.iter().all(|feed| feed.fallback),
        "both consumers fell back (the empty one silently)"
    );
}

#[test]
fn joint_future_end_disposes_frame_without_disposing_call() {
    let mut previous_generation = None;
    for (b_begin_first, fallback_b) in [(false, false), (true, false), (false, true), (true, true)]
    {
        eprintln!("future-END arm: b_begin_first={b_begin_first}, fallback_b={fallback_b}");
        let mut fixture = CanonicalFanoutScene::prior_sealed();
        let generation = fixture.attached.generation();
        assert!(previous_generation.is_none_or(|previous| generation > previous));
        previous_generation = Some(generation);
        let a = std::process::id();
        let b = fixture._child.id();
        let (begin_a, end_a) = fixture.scene.encoded(a, 0, "C_SignInit", 2);
        let (begin_b, end_b) = fixture.scene.encoded(b, 0, "C_SignInit", 2);
        for begin in if b_begin_first {
            [begin_b, begin_a]
        } else {
            [begin_a, begin_b]
        } {
            fixture.scene.drain.source_mut().push_record(begin.to_vec());
        }
        fixture.scene.drain.source_mut().push_record(end_b.to_vec());
        let mut q1 = fixture.audited(1, 1, &BirthFault);
        assert!(q1.failure_for_test().is_none());
        let h0 = fixture.scene.real.h0.clone();
        let b_caller = fixture
            .feeds()
            .iter()
            .find(|feed| {
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .semantic_bindings()
                    .get(feed.caller)
                    .unwrap()
                    .pin()
                    .pid()
                    == b
            })
            .unwrap()
            .caller;
        let mut births = RefuseOneBirth {
            inner: NativeFrameBirths {
                h0: &h0,
                attached: &fixture.attached,
                retained: &mut fixture.births,
                seen: Vec::new(),
                unreadable: false,
            },
            refused: fallback_b.then_some(b_caller),
        };
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            let mut zero = 0;
            assert_eq!(
                q1.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut zero),
                Err(RawQuantumRefusal::DispositionMismatch),
                "zero credit still validates the original target binding"
            );
            q1.bind_targets(&ports).unwrap();
            let diagnosis = ports.read().1.adapter().seal_stage_diagnosis();
            let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
            let mut future = 0;
            let mut delivered = 0;
            for _ in 0..2 {
                let original_progress = q1.consumer_progress_for_test();
                let seen = births.inner.seen.len();
                let (registry, owner, _, _) = ports.read();
                let charged = registry.semantic_resource_snapshot().charged_bytes;
                let roles = owner.ledger().roles_for_test();
                let claims = owner.adapter().invocation_claims_for_test();
                for _ in 0..2 {
                    assert_eq!(
                        q1.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut zero),
                        Ok(QuantumSealProgress::LocalPending)
                    );
                    assert_eq!(zero, 0);
                    assert_eq!(q1.consumer_progress_for_test(), original_progress);
                    assert_eq!(
                        births.inner.seen.len(),
                        seen,
                        "zero credit takes no native birth"
                    );
                    let (registry, owner, _, _) = ports.read();
                    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, charged);
                    assert_eq!(owner.ledger().roles_for_test(), roles);
                    assert_eq!(owner.adapter().invocation_claims_for_test(), claims);
                }
                let (_polls, outcome, mut remaining, decided_visits) =
                    drive_frame_seal_until_decided(
                        &mut q1,
                        &mut ports,
                        &mut births,
                        &BirthFault,
                        rows,
                        "q1 advance",
                    );
                match outcome {
                    QuantumSealProgress::AwaitFutureInput => {
                        future += 1;
                        assert_eq!(
                            decided_visits + 1,
                            1 - remaining,
                            "the deciding poll charges its scan plus the one-unit Future advance"
                        );
                        assert_eq!(
                            remaining, 0,
                            "one real Future transition costs one shared action"
                        );
                        assert_eq!(
                            q1.consumer_progress_for_test(),
                            (
                                original_progress.0 - 1,
                                original_progress.1 + 1,
                                original_progress.2 + 1
                            )
                        );
                        let advanced = q1.consumer_progress_for_test();
                        let seen = births.inner.seen.len();
                        assert_eq!(
                            q1.seal_next_bounded(
                                &mut ports,
                                &mut births,
                                &BirthFault,
                                &mut remaining,
                            ),
                            Ok(if advanced.0 == 0 {
                                QuantumSealProgress::AwaitFutureInput
                            } else {
                                QuantumSealProgress::LocalPending
                            })
                        );
                        assert_eq!(remaining, 0);
                        assert_eq!(q1.consumer_progress_for_test(), advanced);
                        assert_eq!(births.inner.seen.len(), seen);
                    }
                    QuantumSealProgress::DeliveryReady => {
                        delivered += 1;
                        assert_eq!(
                            decided_visits, 0,
                            "the deciding poll scans nothing new past the completed barrier"
                        );
                        assert_eq!(
                            remaining, 1,
                            "ordinary delivery keeps its own existing charges"
                        );
                        assert!(matches!(
                            q1.deliver_next(&mut ports).unwrap(),
                            QuantumSealProgress::LocalPending
                                | QuantumSealProgress::AwaitFutureInput
                        ));
                    }
                    progress => panic!("unexpected q1 progress: {progress:?}"),
                }
            }
            assert_eq!((future, delivered), (1, 1));
            let finished_progress = q1.consumer_progress_for_test();
            let seen = births.inner.seen.len();
            let mut remaining = 1;
            for _ in 0..2 {
                assert_eq!(
                    q1.seal_next_bounded(&mut ports, &mut births, &BirthFault, &mut remaining),
                    Ok(QuantumSealProgress::AwaitFutureInput)
                );
                assert_eq!(
                    remaining, 1,
                    "an already Future consumer is not charged twice"
                );
                assert_eq!(q1.consumer_progress_for_test(), finished_progress);
                assert_eq!(births.inner.seen.len(), seen);
            }
        }
        drop(births);
        let starts = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test();
        assert_eq!(starts.len(), 1);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_start_bytes_for_test((u64::from(a), 2)),
            Some(begin_a),
            "fallback retains the exact original incomplete START bytes"
        );
        assert_eq!(
            (starts[0].0, starts[0].1),
            (u64::from(a), 2),
            "the original actual A START remains unconverted"
        );
        fixture.scene.assert_claims(&[]);
        let roles = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test();
        assert_eq!(
            roles[..4],
            [0, 1, 0, 0],
            "q1 releases physical raw/H9 and keeps only original A H8 custody; associations have their own owners"
        );
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            q1.finish_frame(&mut ports).unwrap_or_else(|(_, reason)| {
                panic!("future genuine END releases only the completed frame: {reason:?}")
            });
        }
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test(),
            starts
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test(),
            roles
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_start_bytes_for_test((u64::from(a), 2)),
            Some(begin_a)
        );
        let before_b = fixture
            .feeds()
            .into_iter()
            .find(|feed| {
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .semantic_bindings()
                    .get(feed.caller)
                    .unwrap()
                    .pin()
                    .pid()
                    == b
            })
            .unwrap();
        assert_eq!((before_b.reduced, before_b.staged), (2, 0));
        assert_eq!(before_b.fallback, fallback_b);
        // The SAME original END arrives through the SAME actual consumer later.
        fixture.scene.drain.source_mut().push_record(end_a.to_vec());
        let mut q2 = fixture.audited(1, 1, &BirthFault);
        assert!(q2.failure_for_test().is_none());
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
            q2.bind_targets(&ports).unwrap();
            let target_count = if fallback_b { 1 } else { 2 };
            for index in 0..target_count {
                assert_eq!(
                    q2.seal_next(&mut ports, &mut births, &BirthFault),
                    Ok(QuantumSealProgress::DeliveryReady)
                );
                assert_eq!(
                    q2.deliver_next(&mut ports),
                    Ok(if index + 1 < target_count {
                        QuantumSealProgress::LocalPending
                    } else {
                        QuantumSealProgress::Complete
                    })
                );
            }
            q2.finish_frame(&mut ports)
                .unwrap_or_else(|(_, reason)| panic!("actual later END settles once: {reason:?}"));
        }
        drop(births);
        assert!(fixture.feeds().iter().all(|feed| {
            feed.reduced == 2
                && feed.staged == 0
                && !feed.degraded
                && feed.fallback == (fallback_b && feed.id == before_b.id)
        }));
        assert_eq!(
            fixture
                .feeds()
                .into_iter()
                .find(|feed| feed.id == before_b.id)
                .unwrap(),
            before_b,
            "empty later work cannot replay or erase B"
        );
        assert!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test()
                .is_empty()
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test()[..4],
            [0, 0, 0, 0]
        );
        fixture.scene.assert_claims(&[]);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state(),
            (3, false)
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_acknowledged_below(),
            0,
            "a future terminal wait never invents a loss void"
        );
    }
}

struct PendingH3Scene {
    fixture: CanonicalFanoutScene,
    frame: IngestedJointQuantum,
    child_c: OwnedStoppedChild,
    c_caller: CallerId,
    c_image: ImageIdentity,
    end_b: [u8; 632],
    _child_d: Option<OwnedStoppedChild>,
}

fn pending_h3_from_stash(
    unmatched_complete: bool,
    audit_fault: &impl crate::semantics_objects::journal::FaultEpoch,
) -> PendingH3Scene {
    pending_h3_with_sibling(unmatched_complete, false, audit_fault)
}

fn pending_h3_with_sibling(
    unmatched_complete: bool,
    dispose_sibling: bool,
    audit_fault: &impl crate::semantics_objects::journal::FaultEpoch,
) -> PendingH3Scene {
    pending_h3_with_sibling_before_audit(
        unmatched_complete,
        dispose_sibling,
        audit_fault,
        |_, _| {},
    )
}
