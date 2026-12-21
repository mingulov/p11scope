
/// Catches treating truthful acquired H3Pending as a permanent local retry.
/// The deferred call is an original collected END, resolved by its existing
/// H0 scan job and retained in the real lane stash; B also keeps a real START.
#[test]
fn joint_pending_h3_stash_disposes_frame_and_claims_original_in_next_quantum() {
    let PendingH3Scene {
        mut fixture,
        frame: mut q1,
        child_c,
        c_caller,
        c_image,
        end_b,
        ..
    } = pending_h3_from_stash(false, &BirthFault);
    let c = child_c.id();
    let b = fixture._child.id();
    assert_eq!(
        q1.failure_for_test().unwrap().gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(matches!(
        q1.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: Some(4),
        }
    ));
    let before_feeds = fixture.feeds();
    let before_claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    assert_eq!(before_claims.0, 1);
    assert_eq!(
        before_claims
            .1
            .iter()
            .map(|(at, _)| *at)
            .collect::<Vec<_>>(),
        [3]
    );
    let before_roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    assert_eq!(before_roles[..4], [0, 3, 0, 1]);
    // v0.8.0 keymeta Task 2: the retained END grows 632 to 648 with
    // the length trailer (spec section 8.3), so the open charge is 1224.
    assert_eq!(
        crate::semantics_objects::journal::JournalAdapter::open_entry_size_for_test(),
        1224
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_open_charges_for_test(),
        [1224; 3]
    );
    let before_starts = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    assert_eq!(before_starts.len(), 3);
    let start_b = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .retained_start_bytes_for_test((u64::from(b), 2))
        .unwrap();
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
        q1.bind_targets(&ports).unwrap();
        let real_producers = h0.0.borrow().collected_producers.clone().unwrap();
        h0.0.borrow_mut().collected_producers = Some(SessionDrainProducers::test_pair(
            real_producers.native_domain(),
            crate::events::EventsDomain::test_standin(real_producers.events_id()),
        ));
        assert_eq!(
            q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::LocalPending),
            "equal numeric EVENTS identity cannot grant a foreign allocation continuation"
        );
        h0.0.borrow_mut().collected_producers = Some(real_producers);
        let retained_outcomes = h0.0.borrow_mut().stash.take_outcomes();
        assert_eq!(
            q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::LocalPending),
            "the old floor grants nothing after actual stash ownership moved"
        );
        assert_eq!(
            h0.0.borrow_mut()
                .stash
                .push_all(Vec::new(), retained_outcomes),
            0
        );
        for _ in 0..2 {
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::AwaitFutureInput)
            );
        }
        assert_eq!(
            q1.seal_next(&mut ports, &mut births, &BirthFault),
            Ok(QuantumSealProgress::AwaitFutureInput)
        );
        let (retained, reason) = q1
            .finish_frame(&mut ports)
            .err()
            .expect("generic finish has no continuation authority");
        assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
        q1 = retained;
        q1.finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .unwrap_or_else(|(_, reason)| {
                panic!("truthful producer-owned pending evidence must allow q2: {reason:?}")
            });
    }
    drop(births);
    assert_eq!(fixture.feeds(), before_feeds);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        before_claims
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
        before_roles
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test(),
        before_starts
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_start_bytes_for_test((u64::from(b), 2)),
        Some(start_b)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (2, false)
    );

    // q2 receives B's exact END and merges C's original Call/New. H0 ordinal
    // order is C=4, then B=5 even though the ring returns B before the merge.
    fixture.scene.drain.source_mut().push_record(end_b.to_vec());
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(c, c_caller, &[0]);
    fixture.scene.prepare_batch(batch, 2);
    let admitted = fixture
        .scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        admitted
            .iter()
            .map(|input| input.h0_ordinal())
            .collect::<Vec<_>>(),
        [4, 5]
    );
    let current = fixture
        .scene
        .real
        .scene
        .coordinator
        .take_prepared_current_for_birth_test()
        .unwrap();
    let current_c = current
        .into_iter()
        .find(|receipt| receipt.image() == c_image)
        .unwrap();
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let ingested = raw
        .ingest(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual next raw: {reason:?}"));
    assert!(
        !ingested.matches_admission(&admitted[0]),
        "C is still the actual q1 allocation"
    );
    assert!(
        ingested.matches_retained_admission(
            &admitted[0],
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
        )
    );
    let claims = claim_and_finish(&mut fixture.scene, &ingested);
    assert!(
        !ingested.matches_retained_admission(
            &admitted[0],
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
        ),
        "the original is claimed at most once"
    );
    assert_eq!(claims.iter().map(|(at, _)| *at).collect::<Vec<_>>(), [4, 5]);
    let actual_claims = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    assert_eq!(actual_claims.0, 3);
    assert_eq!(
        actual_claims
            .1
            .iter()
            .map(|(at, _)| *at)
            .collect::<Vec<_>>(),
        [3, 4, 5]
    );
    fixture.retain_collected_birth(&admitted[0], current_c, claims[0].1);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let mut q2 = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    assert!(q2.failure_for_test().is_none());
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
        q2.bind_targets(&ports).unwrap();
        for remaining in [2, 1, 0] {
            assert_eq!(
                q2.seal_next(&mut ports, &mut births, &BirthFault),
                Ok(QuantumSealProgress::DeliveryReady)
            );
            assert_eq!(
                q2.deliver_next(&mut ports),
                Ok(if remaining == 0 {
                    QuantumSealProgress::Complete
                } else {
                    QuantumSealProgress::LocalPending
                })
            );
        }
        q2.finish_frame(&mut ports)
            .unwrap_or_else(|(_, reason)| panic!("originals settle once: {reason:?}"));
    }
    drop(births);
    assert_eq!(
        fixture.feeds().iter().map(|feed| feed.reduced).sum::<u64>(),
        5
    );
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.staged == 0 && !feed.degraded && !feed.fallback)
    );
    fixture.scene.assert_claims(&[]);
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
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (3, false)
    );
}

#[test]
fn joint_pending_h3_keeps_unmatched_complete_original_local() {
    let PendingH3Scene {
        mut fixture,
        frame: mut q1,
        child_c: _child_c,
        ..
    } = pending_h3_from_stash(true, &BirthFault);
    assert_eq!(
        q1.failure_for_test().unwrap().gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(matches!(
        q1.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 5,
            pending_floor: Some(4),
        }
    ));
    let before_feeds = fixture.feeds();
    let owner = fixture.scene.real.scene.coordinator.joint_capture();
    let claims = owner.adapter().invocation_claims_for_test();
    let starts = owner.adapter().retained_starts_for_test();
    let roles = owner.ledger().roles_for_test();
    assert_eq!(starts.len(), 4);
    assert_eq!(claims.0, 1);
    assert_eq!(roles[..4], [0, 4, 0, 1]);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q1.bind_targets(&ports).unwrap();
        for _ in 0..2 {
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::LocalPending)
            );
        }
        let (same, reason) = q1
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .err()
            .expect("a truthful floor cannot forgive an unrelated completed original");
        assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
        q1 = same;
        assert!(q1.finish_frame(&mut ports).is_err());
    }
    assert_eq!(fixture.feeds(), before_feeds);
    let owner = fixture.scene.real.scene.coordinator.joint_capture();
    assert_eq!(owner.adapter().invocation_claims_for_test(), claims);
    assert_eq!(owner.adapter().retained_starts_for_test(), starts);
    assert_eq!(owner.ledger().roles_for_test(), roles);
    assert_eq!(
        fixture
            .scene
            .real
            .h0
            .0
            .borrow()
            .stash
            .min_outcome_position(),
        Some(4)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        (2, false)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0
    );
}

#[test]
fn joint_pending_h3_continuation_cannot_forgive_native_fault() {
    struct ChangedFault;
    impl crate::semantics_objects::journal::FaultEpoch for ChangedFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(1)
        }
    }
    let PendingH3Scene {
        mut fixture,
        frame: mut q1,
        child_c: _child_c,
        ..
    } = pending_h3_from_stash(false, &ChangedFault);
    let original = q1.failure_for_test().unwrap();
    assert_eq!(
        original.gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(
        original.effects.effects.is_empty(),
        "pending refuses without loss effects"
    );
    let effects = original.effects.clone();
    let roles = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q1.bind_targets(&ports).unwrap();
        assert_eq!(
            q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput)
        );
        assert_eq!(q1.failure_for_test().unwrap().effects, effects);
        if q1
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .is_err()
        {
            panic!("an owned pending continuation finishes past the carried fault");
        }
    }
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .fault_baseline_for_test(),
        Some(0),
        "the reread pending carries no pin advance"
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
            .reference_h3_audit_state(),
        (2, false)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        0
    );
}

#[test]
fn joint_reread_plus_h3_pending_keeps_pending_and_absorbs_nothing() {
    // Mixed reread + H3 pending at the frame boundary: a seal-time
    // native move must not absorb across undisposed H3 history. The
    // frame refuses with H3Pending (not FaultChanged, never Ok),
    // retains its original custody (pending floor 4, staged max 3),
    // counts no absorb, and cannot convert until H3 disposes.
    struct ChangedFault;
    impl crate::semantics_objects::journal::FaultEpoch for ChangedFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(1)
        }
    }
    let PendingH3Scene {
        mut fixture,
        frame: mut q1,
        ..
    } = pending_h3_from_stash(false, &ChangedFault);
    let failure = q1
        .failure_for_test()
        .expect("mixed reread+H3 must refuse, never absorb");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(matches!(
        q1.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: Some(4),
        }
    ));
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 0, "pending voids nothing");
    assert_eq!(
        diagnosis.audit_fault_absorbed_chain, 0,
        "no absorb across pending H3"
    );
    assert_eq!(diagnosis.audit_fault_absorbed_reread, 0);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q1.bind_targets(&ports).unwrap();
        assert_eq!(
            q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput),
            "the pending frame awaits future H0 input, it never converts"
        );
    }
}

#[test]
fn joint_chain_plus_h3_pending_carries_baseline_and_defers() {
    // Mixed chain + H3 pending at the frame boundary: a
    // between-collection native move (bracket 1/1 against a pinned 0)
    // must not strand the frame on the stale pin. The frame refuses
    // with H3Pending (never Ok, never a void), carries the audited
    // close into the pin, and defers to future H0 input once the
    // live producer owns its exact floor.
    struct ChangedFault;
    impl crate::semantics_objects::journal::FaultEpoch for ChangedFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(1)
        }
    }
    let PendingH3Scene {
        mut fixture,
        frame: mut q1,
        ..
    } = pending_h3_with_subject_before_audit_with_collect(
        false,
        false,
        false,
        &ChangedFault,
        &ChangedFault,
        |fixture, _| {
            // The pending original was minted before the era move;
            // pose the new era H0 reached via its clean gap tick, so
            // the continuation watermark matches the chain audit.
            fixture
                .scene
                .real
                .h0
                .0
                .borrow_mut()
                .capture
                .pose_fault_for_test(1);
        },
    );
    let failure = q1
        .failure_for_test()
        .expect("mixed chain+H3 must refuse, never absorb");
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::H3Pending
    );
    assert!(matches!(
        q1.audit_for_test().h3_for_test(),
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: Some(4),
        }
    ));
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .fault_baseline_for_test(),
        Some(1),
        "the verified chain close rides the pending refusal"
    );
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .joint_void_diagnosis();
    assert_eq!(diagnosis.void_audit, 0, "pending voids nothing");
    assert_eq!(
        diagnosis.audit_fault_absorbed_chain, 0,
        "no absorb across pending H3"
    );
    assert_eq!(diagnosis.audit_fault_absorbed_reread, 0);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        q1.bind_targets(&ports).unwrap();
        assert_eq!(
            q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput),
            "the owned pending frame defers, it never sticks on the old pin"
        );
    }
}
