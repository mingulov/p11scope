
/// A delivered negative span is not fallback or released history. The real
/// producer's refresh-stashed C original must allow the next quantum while
/// A's exact START/claim/H9 remains owned, even though A's key is tainted.
#[test]
fn key_operation_s1only_sibling_pending_h3_reaches_next_frame() {
    // Healthy progress, native loss in q2, and a damaged original H9 role.
    for arm in 0..3 {
        let PendingH3Scene {
            mut fixture,
            frame: mut q1,
            child_c,
            c_caller,
            c_image,
            end_b,
            ..
        } = pending_h3_with_sibling(true, true, &BirthFault);
        use crate::semantics_objects::journal::JournalGap;
        let gaps = q1
            .original_failures_for_test()
            .map(|failure| failure.gap)
            .collect::<Vec<_>>();
        assert_eq!(gaps, [JournalGap::ImageTainted, JournalGap::H3Pending]);
        let effects = q1
            .original_failures_for_test()
            .next()
            .unwrap()
            .effects
            .effects
            .len();
        assert!(
            effects != 0,
            "genuine prior live object produces original loss effects"
        );
        assert!(matches!(
            q1.audit_for_test().h3_for_test(),
            H3DispositionEvidence::Clean {
                staged_max: 5,
                pending_floor: Some(4),
            }
        ));
        let coordinator = &fixture.scene.real.scene.coordinator;
        let a = coordinator
            .registry()
            .joint_feed_targets()
            .find(|target| {
                q1.failure_for_test()
                    .unwrap()
                    .affects_domain(target.bootstrap().domain())
            })
            .unwrap();
        let direct = coordinator
            .registry()
            .instance_semantic_edges()
            .find(|record| record.caller == a.caller() && record.id != a.id())
            .unwrap()
            .id;
        let direct_before = fixture.s1_counts(direct);
        assert_eq!(direct_before, (1, 1, 0, 0, 1));
        let feeds = fixture.feeds();
        let claims = coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert_eq!(claims.0, 1);
        assert_eq!(
            claims
                .1
                .iter()
                .map(|(ordinal, _)| *ordinal)
                .collect::<Vec<_>>(),
            [3]
        );
        let starts = coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test();
        let roles = coordinator.joint_capture().ledger().roles_for_test();
        assert_eq!(roles[..4], [0, 3, 0, 1]);
        let audit = coordinator.reference_h3_audit_state();
        assert_eq!(audit, (2, false));
        let h0 = fixture.scene.real.h0.clone();
        let stash_originals = fixture
            .scene
            .real
            .lane
            .with_pending_h3_continuation(|pending| {
                pending
                    .originals()
                    .map(|(position, origin, record, resource)| {
                        (
                            position,
                            origin,
                            record.event.ts_ns,
                            resource.map(|resource| resource.invocation()),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap();
        assert_eq!(stash_originals.len(), 1);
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
                Ok(QuantumSealProgress::LocalPending),
                "the original negative has not reached its consumer"
            );
            let (retained, reason) = q1
                .finish_frame(&mut ports)
                .err()
                .expect("generic finish cannot consume pending H3");
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            q1 = retained;
        }
        // Work includes a visit to an earlier nonaffecting target. Read the
        // SAME original cursor; no assumed one-call/one-effect mapping or
        // unbounded retry can hide a stranded negative consumer.
        let bound = effects
            + fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feed_targets()
                .count();
        for _ in 0..bound {
            if q1.negative_effects_complete_for_test(a.bootstrap().domain()) == Some(true) {
                break;
            }
            {
                let mut ports = fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_frame_ports(&fixture.scene.producers)
                    .unwrap();
                assert_eq!(
                    q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                    Ok(QuantumSealProgress::LocalPending),
                    "every incomplete original span refuses Future"
                );
            }
            fixture.deliver_one_work(&mut q1);
        }
        assert_eq!(
            q1.negative_effects_complete_for_test(a.bootstrap().domain()),
            Some(true),
            "a nonaffecting target cannot starve the later original negative span"
        );
        assert_eq!(
            fixture.feeds(),
            feeds,
            "q1 delivers negative effects without replay/disposal"
        );
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test(),
            starts
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert_eq!(coordinator.reference_h3_audit_state(), audit);
        assert_eq!(coordinator.reference_h3_acknowledged_below(), 0);
        if arm == 2 {
            // An actual lost membership is not excused by an effects cursor
            // or a numeric position. No repair/mint is supplied by this test.
            let coordinator = &mut fixture.scene.real.scene.coordinator;
            coordinator
                .joint_capture_mut()
                .ledger_mut()
                .release_collected(fixture.scene.producers.native_domain(), 3);
            let damaged_roles = coordinator.joint_capture().ledger().roles_for_test();
            assert_eq!(damaged_roles[3], 0);
            let mut ports = coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::LocalPending)
            );
            let (retained, reason) = q1
                .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
                .err()
                .expect("missing original H9 role refuses");
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            drop(retained);
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .ledger()
                    .roles_for_test(),
                damaged_roles
            );
            continue;
        }
        {
            let mut ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            let real = h0.0.borrow().collected_producers.clone().unwrap();
            h0.0.borrow_mut().collected_producers = Some(SessionDrainProducers::test_pair(
                real.native_domain(),
                EventsDomain::test_standin(real.events_id()),
            ));
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::LocalPending)
            );
            h0.0.borrow_mut().collected_producers = Some(real);
            let original_stash = h0.0.borrow_mut().stash.take_outcomes();
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::LocalPending)
            );
            assert_eq!(
                h0.0.borrow_mut().stash.push_all(Vec::new(), original_stash),
                0
            );
            assert_eq!(
                q1.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::AwaitFutureInput),
                "delivered original negative plus exact producer continuation must allow q2"
            );
            let (retained, reason) = q1
                .finish_frame(&mut ports)
                .err()
                .expect("Future still grants no generic finish");
            assert_eq!(reason, RawQuantumRefusal::H3Undisposed);
            q1 = retained;
            q1.finish_pending_h3(&mut ports, &fixture.scene.real.lane)
                .unwrap_or_else(|(_, reason)| {
                    panic!("original pending sibling continuation arm{arm}: {reason:?}")
                });
        }
        assert_eq!(fixture.feeds(), feeds);
        let coordinator = &fixture.scene.real.scene.coordinator;
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .retained_starts_for_test(),
            starts
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            claims
        );
        assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
        assert_eq!(coordinator.reference_h3_audit_state(), audit);
        assert_eq!(coordinator.reference_h3_acknowledged_below(), 0);
        assert_eq!(
            fixture
                .scene
                .real
                .lane
                .with_pending_h3_continuation(|pending| {
                    pending
                        .originals()
                        .map(|(position, origin, record, resource)| {
                            (
                                position,
                                origin,
                                record.event.ts_ns,
                                resource.map(|resource| resource.invocation()),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap(),
            stash_originals
        );

        // The next actual collection merges C's retained q1 original and B's
        // real END; it cannot replay the already-direct S1Only sibling.
        let fault = FrameFault::clean();
        if arm == 1 {
            fault.epoch.set(1);
        }
        fixture.scene.drain.source_mut().push_record(end_b.to_vec());
        let raw = fixture.scene.collect_with_fault(&fault);
        fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = fixture.scene.real.tick();
        fixture.scene.admit_providers(child_c.id(), c_caller, &[0]);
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
            [4, 6]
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
        let raw = h0.0.borrow_mut().collected.take().unwrap();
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
            .unwrap_or_else(|(_, reason)| panic!("actual pending sibling q2: {reason:?}"));
        let mut claims_q2 = Vec::new();
        while let Some((position, proof)) = fixture
            .scene
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
        {
            claims_q2.push((position, proof.expect("genuine C/B original admissions")));
        }
        assert_eq!(
            claims_q2
                .iter()
                .map(|(position, _)| *position)
                .collect::<Vec<_>>(),
            [4, 6]
        );
        if arm == 0 {
            fixture.retain_collected_birth(&admitted[0], current_c, claims_q2[0].1);
        }
        // On actual native loss no C birth/Joint grant is minted from claims.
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
        let mut q2 = acquire(&mut fixture.scene, ingested, &fixture.attached, &fault);
        // Arm 1's native move absorbs (no failure); arms 0 and 2 never
        // fault q2.
        assert!(q2.failure_for_test().is_none());
        {
            let ports = fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&fixture.scene.producers)
                .unwrap();
            q2.bind_targets(&ports).unwrap();
        }
        fixture.finish_bounded_batch(q2, false);
        let a_after = fixture
            .feeds()
            .into_iter()
            .find(|feed| feed.id == a.id())
            .unwrap();
        let a_before = feeds.iter().find(|feed| feed.id == a.id()).unwrap();
        assert_eq!(a_after.staged, 0);
        // Arm 1's absorbed fault leaves no frame failure, but without
        // arm 0's retained birth the feed still degrades through the
        // pending path, exactly like arm 2.
        if arm == 0 {
            assert!(a_after.fallback && !a_after.degraded);
            assert_eq!(a_after.reduced - a_before.reduced, 1);
            assert_eq!(a_after.disposed, a_before.disposed);
            assert_eq!(fixture.s1_counts(a.id()), (2, 1, 0, 0, 1));
        } else {
            assert!(a_after.degraded && !a_after.fallback);
            assert_eq!(a_after.reduced, a_before.reduced);
            assert_eq!(a_after.disposed - a_before.disposed, 1);
            assert_eq!(fixture.s1_counts(a.id()), (1, 0, 0, 0, 0));
        }
        assert_eq!(fixture.s1_counts(direct), direct_before);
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
            0
        );
    }
}

fn fallback_history_then_later_fault(next_frame: bool) {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture.push_two("C_SignInit", 2);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let first = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .next()
        .unwrap();
    let initial = fixture.feeds();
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
    let fallback = fixture
        .feeds()
        .into_iter()
        .find(|feed| feed.id == first.id())
        .unwrap();
    assert!(fallback.fallback && !fallback.degraded);
    assert_eq!(
        (fallback.staged, fixture.s1_counts(first.id())),
        (0, (2, 1, 0, 0, 1))
    );
    if next_frame {
        fixture.finish_bounded_batch(frame, false);
        fault.epoch.set(1);
        frame = fixture.audited(0, 0, &fault);
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    } else {
        fault.epoch.set(1);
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
        assert_eq!(
            frame.seal_next(&mut ports, &mut births, &fault),
            Ok(QuantumSealProgress::DeliveryReady)
        );
        assert!(
            !births.seen.is_empty(),
            "the absorbed move lets the seal reach birth"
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
        if next_frame { (1, 0, 0) } else { (0, 1, 0) },
        "the later fault absorbs without voiding (chain in a new frame, reread mid-frame)"
    );
    let mut foreign = CanonicalFanoutScene::prior_sealed();
    let before = fixture.feeds();
    let mut remaining = 1;
    let mut diagnosis = crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
    {
        let mut ports = foreign
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&foreign.scene.producers)
            .unwrap();
        assert_eq!(
            frame.deliver_next_bounded(&mut ports, &mut remaining, &mut diagnosis),
            Err(RawQuantumRefusal::ForeignCapture)
        );
    }
    assert_eq!(remaining, 1);
    assert_eq!(fixture.feeds(), before);
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        let (retained, _) = frame
            .finish_frame(&mut ports)
            .err()
            .expect("no early finish before actual affecting negative delivery");
        frame = retained;
    }
    for _ in 0..128 {
        if fixture.deliver_one_work(&mut frame) == QuantumSealProgress::Complete {
            break;
        }
    }
    assert_eq!(
        fixture.s1_counts(first.id()),
        (2, 1, 0, 0, 1),
        "the absorb keeps S1Only history loss-free with the live operation active"
    );
    let after = fixture
        .feeds()
        .into_iter()
        .find(|feed| feed.id == first.id())
        .unwrap();
    assert!(after.fallback && !after.degraded);
    assert_eq!(
        (after.reduced, after.disposed, after.staged),
        (fallback.reduced, fallback.disposed, 0)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .feed_mode_for_test(first.id()),
        Some(crate::semantics_key_use::FeedMode::S1Only)
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .open()
            .keys()
            .any(|(id, _)| *id == first.id()),
        "the absorb invalidates nothing; the keyuse stays open"
    );
    for feed in fixture.feeds() {
        let prior = initial.iter().find(|old| old.id == feed.id).unwrap();
        if feed.id != first.id() {
            assert!(
                !feed.degraded && !feed.fallback,
                "the absorb leaves other feeds Joint and clean"
            );
            assert_eq!(
                feed.reduced - prior.reduced + feed.disposed - prior.disposed,
                1
            );
        }
    }
    let counts = fixture.s1_counts(first.id());
    let evidence = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .keyuse_for_test()
        .evidence();
    for _ in 0..3 {
        fixture.deliver_one_work(&mut frame);
    }
    assert_eq!(fixture.s1_counts(first.id()), counts);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .evidence(),
        evidence
    );
    fixture.finish_bounded_batch(frame, false);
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
fn key_operation_joint_fallback_then_same_frame_move_absorbs_without_invalidation() {
    fallback_history_then_later_fault(false);
}

#[test]
fn key_operation_s1only_history_next_frame_move_absorbs_without_invalidation() {
    fallback_history_then_later_fault(true);
}

/// A genuine S1Only C may have an exact successful key claim without a Joint
/// birth grant. Its negative must consume only that original and must not
/// strand the healthy, disjoint A/B targets or retire their live objects.
#[test]
fn key_operation_s1only_own_claim_disposes_disjoint_raw() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let before_model = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    let child_c = OwnedStoppedChild::new();
    let caller = fixture.scene.real.bind(
        child_c.id(),
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    for (sequence, name) in ["C_SignInit", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture
            .scene
            .push(child_c.id(), 0, name, sequence as u64 + 1);
    }
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(child_c.id(), caller, &[0]);
    fixture.scene.prepare_batch(batch, 3);
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let mut ingested = raw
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
        .unwrap_or_else(|(_, reason)| panic!("original C raw: {reason:?}"));
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let mut claims = Vec::new();
    while let Some((position, proof)) = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
    {
        assert!(
            proof.is_ok(),
            "successful real C claims are not a Joint feed grant"
        );
        claims.push(position);
    }
    assert_eq!(claims, [3, 4, 5]);
    let original_claims = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let starts = coordinator
        .joint_capture()
        .adapter()
        .retained_starts_for_test();
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    assert_eq!(roles[..4], [0, 3, 0, 0]);
    let mut staged = 0;
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap_or_else(|reason| {
            panic!("exact own S1Only claim must retain negative disposition, not stall: {reason:?}")
        })
    {
        staged += 1;
    }
    assert_eq!(staged, 3);
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        original_claims
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test(),
        starts
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let c = coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == caller)
        .unwrap()
        .id;
    assert_eq!(
        coordinator.registry().feed_mode_for_test(c),
        Some(crate::semantics_key_use::FeedMode::S1Only)
    );
    assert_eq!(fixture.s1_counts(c), (3, 1, 1, 0, 0));
    let mut frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    assert_eq!(
        frame.failure_for_test().unwrap().gap,
        crate::semantics_objects::journal::JournalGap::DomainTainted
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
    fixture.scene.assert_claims(&[]);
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
    fixture.finish_bounded_batch(frame, false);
    assert_eq!(fixture.s1_counts(c), (3, 1, 1, 0, 0));
    let after_model = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    for object in &before_model.objects {
        assert_eq!(
            after_model.object(object.id).unwrap().lifetime,
            Lifetime::Live
        );
    }
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| feed.staged == 0 && !feed.degraded && !feed.fallback)
    );
}

/// Scripted discovery service for the progress tests: no Engine and no
/// transport. Every credit reports a pending backlog with zero records
/// and counts the call; the first `progressed_for` credits report Engine
/// progress, later ones report none.
struct DiscoveryScriptIo<'a> {
    producers: &'a SessionDrainProducers,
    discovery: &'a crate::events::DiscoveryDomain,
    calls: Cell<usize>,
    progressed_for: usize,
}
