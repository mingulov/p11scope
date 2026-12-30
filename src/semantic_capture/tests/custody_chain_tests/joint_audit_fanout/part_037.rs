
#[test]
fn joint_raw_disposition_audits_original_failures_once() {
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let fault = DisposedNativeFault(fixture.scene.real.h0.clone());
    let domains = fixture
        .receipts()
        .into_iter()
        .map(|receipt| receipt.domain())
        .collect::<Vec<_>>();
    fixture.scene.drain.source_mut().push_record(vec![0; 17]);
    let raw = fixture.scene.prepare(0);
    let identity = raw.h0_identity();
    let before_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let before_model = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    assert_eq!(
        before_model
            .objects
            .iter()
            .filter(|object| object.lifetime == Lifetime::Live)
            .count(),
        2
    );
    let before_h3 = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_h3_audit_state();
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
    let (raw, reason) = raw
        .dispose_without_ingest(
            fixture.scene.real.scene.coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::NoAdmission,
        )
        .err()
        .expect("failure storage must be paid before the original model/key/frontier changes");
    assert!(matches!(
        reason,
        RawQuantumRefusal::Resource(_) | RawQuantumRefusal::Capacity
    ));
    assert!(raw.h0_identity() == identity);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test(),
        before_roles
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project(),
        before_model
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        before_h3
    );
    drop(hold);
    let disposed = raw
        .dispose_without_ingest(
            fixture.scene.real.scene.coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::NoAdmission,
        )
        .unwrap_or_else(|(_, reason)| panic!("paid original raw negative: {reason:?}"));
    let failure = disposed
        .failure()
        .expect("malformed original has an affecting loss");
    assert!(!failure.effects.effects.is_empty());
    for domain in domains {
        assert!(failure.affects_domain(domain));
    }
    let original_span = failure.effects.effects.as_ptr();
    let original_len = failure.effects.effects.len();
    let original_gap = failure.gap;
    fixture
        .scene
        .real
        .scene
        .coordinator
        .dispose_prepared_claims_s1();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.scene.real.lane)
    );
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        fixture.scene.real.lane.domain(),
        EventsDomain::test_standin(fixture.scene.producers.events_id()),
    );
    let (disposed, reason) = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(disposed, &foreign, &fixture.attached, &fault)
        .err()
        .expect("equal IDs do not own the original disposed allocation");
    assert_eq!(reason, RawQuantumRefusal::ForeignCapture);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state()
            .0,
        before_h3.0
    );
    let frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &fault,
        )
        .unwrap_or_else(|(_, reason)| panic!("same-owner disposed audit: {reason:?}"));
    let carried = frame
        .original_failures_for_test()
        .find(|failure| failure.effects.effects.as_ptr() == original_span)
        .expect("the original buffer is transferred, not regenerated");
    assert_eq!(
        (carried.gap, carried.effects.effects.len()),
        (original_gap, original_len)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (before_h3.0 + 1, false)
    );
    finish_disposed_negative_frame(&mut fixture, frame, &fault);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project()
            .objects
            .iter()
            .filter(|object| object.lifetime == Lifetime::Live)
            .count(),
        0
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state()
            .0,
        before_h3.0 + 1
    );

    // Marked original S1Only subjects belong to the ingested two-original
    // union. A later raw owner cannot silently consume them as a third cause.
    let (mut marked, mut ingested, _, _) = prepared_birth_originals(1, false, false);
    while marked
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission_with_disposition(&marked.producers, &mut ingested)
        .unwrap()
    {}
    assert!(
        marked
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&marked.real.lane)
    );
    let starts = marked
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let roles = marked
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let h3 = marked.real.scene.coordinator.reference_h3_audit_state();
    let mut raw = marked.collect_with_fault(&BirthFault);
    {
        let mut owned = marked.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
        capture.tick_collected_with(io, &mut raw).unwrap();
    }
    let (_, reason) = raw
        .dispose_without_ingest(
            marked.real.scene.coordinator.joint_capture_mut(),
            &marked.producers,
            RawDisposeReason::Empty,
        )
        .err()
        .expect("the ingested subject owner must remain untouched");
    assert_eq!(reason, RawQuantumRefusal::DispositionMismatch);
    assert_eq!(
        marked
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test(),
        starts
    );
    assert_eq!(
        marked
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test(),
        roles
    );
    assert_eq!(marked.real.scene.coordinator.reference_h3_audit_state(), h3);
}

#[test]
fn joint_raw_disposition_quiet_and_pending_paths_are_finite() {
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    // No previous admitted call exists: the actual negative finalizer must
    // take this genuine H3 without manufacturing seal_admission or genesis.
    let mut empty = JointScene::for_audit(1);
    let raw = empty.prepare(0);
    let identity = raw.h0_identity();
    let disposed = raw
        .dispose_without_ingest(
            empty.real.scene.coordinator.joint_capture_mut(),
            &empty.producers,
            RawDisposeReason::Empty,
        )
        .unwrap_or_else(|(_, reason)| panic!("first actual empty raw: {reason:?}"));
    assert!(disposed.failure().is_none());
    empty.real.scene.coordinator.dispose_prepared_claims_s1();
    assert!(
        empty
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&empty.real.lane)
    );
    let attached = attachment(&mut empty);
    let mut frame = empty
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(disposed, &empty.producers, &attached, &BirthFault)
        .unwrap_or_else(|(_, reason)| panic!("negative H3 needs no admission: {reason:?}"));
    let mut ports = empty
        .real
        .scene
        .coordinator
        .joint_frame_ports(&empty.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    let done = frame
        .finish_frame(&mut ports)
        .unwrap_or_else(|(_, reason)| panic!("zero-head original: {reason:?}"));
    assert!(done.identity() == identity);
    assert_eq!(
        empty.real.scene.coordinator.reference_h3_audit_state(),
        (1, false)
    );

    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let pid = std::process::id();
    let (begin, end) = fixture.scene.encoded(pid, 0, "C_SignInit", 2);
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    let q1 = fixture.audited(0, 0, &BirthFault);
    let mut q1 = Some(q1);
    {
        let h0 = fixture.scene.real.h0.clone();
        let mut births = NativeFrameBirths {
            h0: &h0,
            attached: &fixture.attached,
            retained: &mut fixture.births,
            seen: Vec::new(),
            unreadable: false,
        };
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q1.as_mut().unwrap().bind_targets(&ports).unwrap();
        let mut future = false;
        for _ in 0..16 {
            let held = q1.as_mut().unwrap();
            held.seal_next(&mut ports, &mut births, &BirthFault)
                .unwrap();
            let mut work = 1;
            let mut diagnosis =
                crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
            if held
                .deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
                .unwrap()
                == QuantumSealProgress::AwaitFutureInput
            {
                future = true;
                break;
            }
        }
        assert!(
            future,
            "the actual unreturned BEGIN needs genuine future input"
        );
        q1.take()
            .unwrap()
            .finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("genuine waiting H8 BEGIN: {reason:?}"));
    }
    let starts = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(starts.len(), 1);
    let raw = fixture.scene.prepare(0);
    let disposed = raw
        .dispose_without_ingest(
            fixture.scene.real.scene.coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::Empty,
        )
        .unwrap_or_else(|(_, reason)| panic!("same-owner quiet raw: {reason:?}"));
    fixture
        .scene
        .real
        .scene
        .coordinator
        .dispose_prepared_claims_s1();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.scene.real.lane)
    );
    let frame = fixture
        .scene
        .real
        .scene
        .coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &BirthFault,
        )
        .unwrap_or_else(|(_, reason)| panic!("genuine future-only disposed frame: {reason:?}"));
    assert!(frame.failure_for_test().is_none());
    finish_disposed_negative_frame(&mut fixture, frame, &BirthFault);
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
    fixture.scene.drain.source_mut().push_record(end.to_vec());
    let mut q3 = fixture.audited(1, 1, &BirthFault);
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q3.bind_targets(&ports).unwrap();
    }
    fixture.finish_bounded_batch(q3, false);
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

    // A real pending floor does not excuse a different original COMPLETE.
    // Try the new negative handoff while the original H3 is still untaken.
    let _unmatched =
        pending_h3_with_sibling_before_audit(true, false, &BirthFault, |fixture, _| {
            let owner = fixture.scene.real.scene.coordinator.joint_capture();
            let starts = owner.adapter().retained_starts_for_test();
            let claims = owner.adapter().invocation_claims_for_test();
            let roles = owner.ledger().roles_for_test();
            let h3 = fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state();
            assert_eq!(starts.len(), 4);
            assert_eq!(claims.0, 1);
            assert_eq!(roles[..4], [0, 4, 0, 1]);
            assert!(h3.1);
            let mut raw = fixture.scene.collect_with_fault(&BirthFault);
            {
                let mut owned = fixture.scene.real.h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.tick_collected_with(io, &mut raw).unwrap();
            }
            let disposed = raw
                .dispose_without_ingest(
                    fixture.scene.real.scene.coordinator.joint_capture_mut(),
                    &fixture.scene.producers,
                    RawDisposeReason::Empty,
                )
                .unwrap_or_else(|(_, reason)| panic!("genuine empty collection: {reason:?}"));
            let (_, reason) = fixture
                .scene
                .real
                .scene
                .coordinator
                .audit_disposed_quantum(
                    disposed,
                    &fixture.scene.producers,
                    &fixture.attached,
                    &BirthFault,
                )
                .err()
                .expect("unmatched original COMPLETE must refuse before taking pending H3");
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            let owner = fixture.scene.real.scene.coordinator.joint_capture();
            assert_eq!(owner.adapter().retained_starts_for_test(), starts);
            assert_eq!(owner.adapter().invocation_claims_for_test(), claims);
            assert_eq!(owner.ledger().roles_for_test(), roles);
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .reference_h3_audit_state(),
                h3
            );
        });
}

/// A batch that was given up seals nothing. Calls of it that wait for their
/// proof leave with a later batch, so it must not wait for them: it stood still
/// until the watchdog took the stream away from every program.
#[test]
fn joint_raw_disposition_does_not_wait_for_waiting_calls() {
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let (target, _) = fixture.replay_target();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let registry = coordinator.registry_mut();
    registry.pose_waiting_call_for_test(target.id(), 1_000);
    assert_eq!(registry.joint_staged_count(&target), Some(1));
    let raw = fixture.scene.prepare(0);
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let disposed = raw
        .dispose_without_ingest(
            coordinator.joint_capture_mut(),
            &fixture.scene.producers,
            RawDisposeReason::Empty,
        )
        .unwrap_or_else(|(_, reason)| panic!("quiet batch: {reason:?}"));
    coordinator.dispose_prepared_claims_s1();
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    let frame = coordinator
        .audit_disposed_quantum(
            disposed,
            &fixture.scene.producers,
            &fixture.attached,
            &BirthFault,
        )
        .unwrap_or_else(|(_, reason)| panic!("quiet batch: {reason:?}"));
    finish_disposed_negative_frame(&mut fixture, frame, &BirthFault);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(registry.joint_staged_count(&target), Some(1), "still waits");
}

#[test]
fn joint_raw_disposition_reaches_retained_s1only_history() {
    use crate::semantics_key_use::SealFailureDisposition;
    use crate::semantics_objects::journal::joint_driver::RawDisposeReason;
    use crate::semantics_objects::journal::{H3DispositionEvidence, JournalGap};
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let mut frame = fixture.audited(2, 2, &BirthFault);
    let (first, pid) = fixture.replay_target();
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
    fixture.seal_selected_for_batch(&mut frame, true);
    for _ in 0..32 {
        fixture.deliver_one_work(&mut frame);
        if fixture
            .feeds()
            .iter()
            .find(|feed| feed.id == first.id())
            .unwrap()
            .fallback
        {
            break;
        }
    }
    assert_eq!(fixture.s1_counts(first.id()), (2, 1, 0, 0, 1));
    fixture.finish_bounded_batch(frame, false);
    let fault = FrameFault::clean();
    for sequence in [3, 4, 5] {
        let original_s1 = fixture.s1_counts(first.id());
        assert_eq!(original_s1.4, 1);
        if sequence >= 4 {
            assert!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter()
                    .proof_refused_for_test(first.bootstrap().proof())
            );
        }
        let calls = if sequence == 5 {
            // A fresh actual loss with no new S1 operation cannot count the
            // already-ended call again. Keep collection/fresh fault reads at
            // the same epoch installed by the previous real loss.
            fixture.scene.drain.source_mut().push_record(vec![0; 17]);
            0
        } else {
            let (_, end) = fixture.scene.encoded(pid, 0, "C_SignUpdate", sequence);
            let mut ordinary = end[24..392].to_vec();
            ordinary[108..112].copy_from_slice(&u32::MAX.to_le_bytes());
            fixture.scene.drain.source_mut().push_record(ordinary);
            1
        };
        let raw = fixture.scene.prepare_with_fault(calls, &fault);
        let disposed = raw
            .dispose_without_ingest(
                fixture.scene.real.scene.coordinator.joint_capture_mut(),
                &fixture.scene.producers,
                RawDisposeReason::NoAdmission,
            )
            .unwrap_or_else(|(_, reason)| panic!("localized original affecting raw: {reason:?}"));
        assert!(
            disposed
                .failure()
                .unwrap()
                .affects_domain(first.bootstrap().domain()),
            "localized scope must retain the already-refused S1Only incarnation"
        );
        fixture
            .scene
            .real
            .scene
            .coordinator
            .dispose_prepared_claims_s1();
        while fixture
            .scene
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
        {}
        assert!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&fixture.scene.real.lane)
        );
        fixture
            .scene
            .real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
            .unwrap();
        let before = fixture.s1_counts(first.id());
        if sequence == 5 {
            assert_eq!(
                (before.3, before.4),
                (original_s1.3 + 1, 0),
                "sequence 5: fresh actual loss ends the original S1 operation at publication"
            );
        } else {
            assert_eq!(
                (before.3, before.4),
                (original_s1.3, original_s1.4),
                "sequence {sequence}: ordinary publication must preserve the original S1 operation"
            );
        }
        if sequence == 4 {
            fault.epoch.set(1); // Actual later read, after this original collection.
        }
        let frame = fixture
            .scene
            .real
            .scene
            .coordinator
            .audit_disposed_quantum(
                disposed,
                &fixture.scene.producers,
                &fixture.attached,
                &fault,
            )
            .unwrap_or_else(|(_, reason)| {
                panic!("original raw plus actual later fault: {reason:?}")
            });
        let audited = frame
            .audited_failure_for_test(first.bootstrap().domain())
            .expect("the original negative binds this retained S1Only history");
        if sequence == 3 {
            assert_eq!(audited.failure().gap, JournalGap::ImageTainted);
            assert_eq!(audited.disposition(), SealFailureDisposition::Fallback);
            assert!(matches!(
                audited.h3(),
                H3DispositionEvidence::Clean {
                    pending_floor: None,
                    ..
                }
            ));
        } else if sequence == 4 {
            // The later fault read absorbs (reread site): no new loss,
            // so the original proof-only refusal keeps Fallback.
            assert_eq!(audited.disposition(), SealFailureDisposition::Fallback);
            assert!(
                !frame
                    .original_failures_for_test()
                    .any(|failure| failure.gap == JournalGap::FaultChanged),
                "the absorbed move voids nothing"
            );
        } else {
            assert_eq!(audited.disposition(), SealFailureDisposition::HistoryLoss);
        }
        finish_disposed_negative_frame(&mut fixture, frame, &fault);
        let after = fixture.s1_counts(first.id());
        assert_eq!(
            after.3, before.3,
            "sequence {sequence}: the frame ends nothing twice"
        );
        assert_eq!(
            after.4,
            if sequence == 5 { 0 } else { before.4 },
            "proof-only refusal preserves active S1; actual loss ends it"
        );
    }
}

/// A payload-only envelope must fail against the actual std HashMap requests,
/// including every resize and the bucket allocation retained after removal.
#[test]
fn joint_grant_table_envelope_covers_actual_capacity_transitions() {
    let (fixture, _frame) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    crate::discovery::caller_registry::instance_input::joint_grant_allocation_probe_for_test(
        *fixture.births[0].1.receipt(),
    );
}

/// The complete first-table charge must refuse before the actual original New
/// is moved, even when the pool could cover the visible-entry payload alone.
#[test]
fn joint_grant_allocation_refuses_before_original_new_moves() {
    let mut scene = JointScene::for_audit(1);
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    let caller = scene.real.bind(pid, image, 0);
    scene.push(pid, 0, "C_SignInit", 1);
    let raw = scene.collect_with_fault(&BirthFault);
    let quantum = raw.h0_identity();
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    scene.prepare_batch(batch, 1);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    let original_origin = input.collected_origin();
    assert!(
        original_origin.is_some(),
        "the admission retains its actual collected allocation"
    );
    let mut current = scene
        .real
        .scene
        .coordinator
        .take_prepared_current_for_birth_test()
        .unwrap();
    assert_eq!(current.len(), 1);
    let current = current.pop().unwrap();
    let original_pin = Arc::clone(current.original_pin());
    let registry = scene.real.scene.coordinator.registry();
    let (payload_only, complete) = registry
        .joint_grant_initial_allocation_for_test(&input)
        .unwrap();
    assert!(complete > payload_only);
    let baseline = registry.semantic_resource_snapshot();
    let original_roles = scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let original_claims = scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    for allowance in [payload_only, complete - 1, complete] {
        let hold = registry
            .reserve_semantic_storage(baseline.limit_bytes - baseline.charged_bytes - allowance)
            .unwrap();
        let (reserved, allocations, bytes) =
            crate::test_alloc::count_allocs_during(|| registry.reserve_semantic_storage(complete));
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!(reserved.is_ok(), allowance == complete);
        drop(reserved);
        drop(hold);
        assert_eq!(
            registry.semantic_resource_snapshot().charged_bytes,
            baseline.charged_bytes
        );
        assert!(input.collected_origin() == original_origin);
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test(),
            original_roles
        );
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            original_claims
        );
        assert!(
            scene
                .real
                .h0
                .0
                .borrow()
                .collected
                .as_ref()
                .unwrap()
                .h0_identity()
                == quantum
        );
        assert_eq!(registry.joint_feeds(), 0);
    }
    let candidate = current
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("precharge refusal must preserve the actual collected New"));
    assert!(candidate.quantum == quantum);
    assert_eq!(candidate.receipt.image(), image);
    assert!(Arc::ptr_eq(candidate.receipt.original_pin(), &original_pin));
}
