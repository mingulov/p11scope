
fn pending_h3_with_sibling_before_audit(
    unmatched_complete: bool,
    dispose_sibling: bool,
    audit_fault: &impl crate::semantics_objects::journal::FaultEpoch,
    before_audit: impl FnOnce(&mut CanonicalFanoutScene, &IngestedRaw),
) -> PendingH3Scene {
    pending_h3_with_subject_before_audit(
        unmatched_complete,
        dispose_sibling,
        false,
        audit_fault,
        before_audit,
    )
}

fn pending_h3_with_subject_before_audit(
    unmatched_complete: bool,
    dispose_sibling: bool,
    exact_subject: bool,
    audit_fault: &impl crate::semantics_objects::journal::FaultEpoch,
    before_audit: impl FnOnce(&mut CanonicalFanoutScene, &IngestedRaw),
) -> PendingH3Scene {
    pending_h3_with_subject_before_audit_with_collect(
        unmatched_complete,
        dispose_sibling,
        exact_subject,
        &BirthFault,
        audit_fault,
        before_audit,
    )
}

fn pending_h3_with_subject_before_audit_with_collect(
    unmatched_complete: bool,
    dispose_sibling: bool,
    exact_subject: bool,
    collect_fault: &impl crate::semantics_objects::journal::FaultEpoch,
    audit_fault: &impl crate::semantics_objects::journal::FaultEpoch,
    before_audit: impl FnOnce(&mut CanonicalFanoutScene, &IngestedRaw),
) -> PendingH3Scene {
    assert!(!unmatched_complete || !exact_subject);
    let mut fixture =
        CanonicalFanoutScene::prior_sealed_with_providers(if unmatched_complete { 2 } else { 1 });
    let a = std::process::id();
    let b = fixture._child.id();
    let child_c = OwnedStoppedChild::new();
    let c = child_c.id();
    let c_image = ImageIdentity {
        task_cookie: 73,
        exec_id: 0,
    };
    let c_caller = fixture.scene.real.bind(c, c_image, 0);
    let child_d = exact_subject.then(OwnedStoppedChild::new);
    let d_caller = child_d.as_ref().map(|child| {
        fixture.scene.real.bind(
            child.id(),
            ImageIdentity {
                task_cookie: 74,
                exec_id: 0,
            },
            0,
        )
    });
    let (begin_b, end_b) = fixture.scene.encoded(b, 0, "C_SignInit", 2);
    fixture.scene.push(a, 0, "C_SignInit", 2);
    if let Some(child) = &child_d {
        fixture.scene.push(child.id(), 0, "C_SignInit", 1);
    }
    fixture.scene.push(c, 0, "C_SignInit", 1);
    fixture
        .scene
        .drain
        .source_mut()
        .push_record(begin_b.to_vec());
    if unmatched_complete {
        let caller = fixture
            .births
            .iter()
            .find(|(caller, _, _)| {
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .semantic_bindings()
                    .get(*caller)
                    .unwrap()
                    .pin()
                    .pid()
                    == a
            })
            .unwrap()
            .0;
        fixture.scene.admit_providers(a, caller, &[1]);
        fixture.scene.push(a, 1, "C_SignInit", 3);
    }
    let mut raw = fixture.scene.collect_with_fault(collect_fault);
    let first = {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        io.script.fail_cookie = Some(c_image.task_cookie);
        let first = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(
            first.calls().count(),
            1 + usize::from(unmatched_complete) + usize::from(exact_subject)
        );
        assert_eq!(first.awaiting_floor(), Some(4 + u64::from(exact_subject)));
        first
    };
    let first = SemanticBatch::from_tick_report(
        fixture.scene.real.lane.domain(),
        first,
        Vec::new(),
        now_ns(),
    )
    .unwrap();
    {
        let mut h0 = fixture.scene.real.h0.0.borrow_mut();
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *h0;
        io.script.fail_cookie = None;
        // The actual original scan job owns the q1 birth cut. An empty
        // service of the SAME raw clears its actual pending disposition;
        // every resulting call/receipt moves into the existing lane stash.
        let mut completed = capture.tick_collected_with(io, &mut raw).unwrap();
        assert_eq!(completed.calls().count(), 1);
        assert_eq!(completed.awaiting_floor(), None);
        assert_eq!(
            completed.allocated_below(),
            5 + u64::from(unmatched_complete) + u64::from(exact_subject)
        );
        assert_eq!(
            completed.calls().next().unwrap().position(),
            Some(4 + u64::from(exact_subject))
        );
        assert_eq!(stash_refresh_report(stash, &mut completed).1, 0);
        assert_eq!(
            stash.min_outcome_position(),
            Some(4 + u64::from(exact_subject))
        );
    }
    if let (Some(child), Some(caller)) = (&child_d, d_caller) {
        fixture.scene.admit_providers(child.id(), caller, &[0]);
    }
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(first);
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .count(),
        1 + usize::from(unmatched_complete) + usize::from(exact_subject)
    );
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| {
            panic!("the genuine same raw is now H0 disposed: {reason:?}")
        });
    let first_claim = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .unwrap();
    assert_eq!(first_claim.0, 3);
    assert!(first_claim.1.is_ok());
    if exact_subject {
        let (ordinal, proof) = coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .unwrap();
        assert_eq!(ordinal, 4);
        let proof = proof.expect("the S1Only subject has its actual retained exact key");
        let input = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .find(|input| input.h0_ordinal() == ordinal)
            .unwrap();
        assert!(proof.matches_admitted(input));
        assert!(coordinator.registry().admitted_feed_is_s1only(input));
    }
    if unmatched_complete {
        let adapter = coordinator.joint_capture_mut().adapter_mut();
        let limit = adapter.no_more_keys_for_test();
        assert_eq!(
            coordinator
                .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
                .unwrap(),
            Some((
                5,
                Err(crate::semantics_objects::journal::AttestationRefusal::KeysExhausted)
            )),
            "late provider is genuinely admitted but gets no key"
        );
        let adapter = coordinator.joint_capture_mut().adapter_mut();
        adapter.limit_keys_for_test(limit);
    }
    assert!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .is_none()
    );
    let mut staged = 0;
    while if dispose_sibling || exact_subject {
        coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
            .unwrap()
    } else {
        coordinator.stage_next_prepared_admission(false, true)
    } {
        staged += 1;
    }
    assert_eq!(
        staged,
        1 + usize::from(unmatched_complete) + usize::from(exact_subject)
    );
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    fixture
        .scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    before_audit(&mut fixture, &ingested);
    let q1 = acquire(&mut fixture.scene, ingested, &fixture.attached, audit_fault);

    PendingH3Scene {
        fixture,
        frame: q1,
        child_c,
        c_caller,
        c_image,
        end_b,
        _child_d: child_d,
    }
}

#[test]
fn joint_s1only_exact_refusal_preserves_pending_continuation() {
    use crate::semantics_objects::journal::JournalGap;
    let captured = Cell::new(None);
    let PendingH3Scene {
        mut fixture,
        mut frame,
        child_c: _child_c,
        _child_d,
        ..
    } = pending_h3_with_subject_before_audit(false, false, true, &BirthFault, |fixture, _| {
        captured.set(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .1
                .into_iter()
                .find(|(at, _)| *at == 4)
                .map(|(_, proof)| proof),
        );
    });
    let proof = captured
        .get()
        .expect("the actual S1Only original owned its claim before audit");
    let failures = frame.original_failures_for_test().collect::<Vec<_>>();
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.gap)
            .collect::<Vec<_>>(),
        [JournalGap::DomainTainted, JournalGap::H3Pending]
    );
    assert!(failures[0].affects_proof_for_test(&proof));
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof)
    );
    assert!(
        coordinator
            .registry()
            .joint_feed_targets()
            .all(|target| !failures[0].affects_domain(target.bootstrap().domain()))
    );
    let claims = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    let h0 = fixture.scene.real.h0.clone();
    {
        let mut ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        let originals = h0.0.borrow_mut().stash.take_outcomes();
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
            Ok(QuantumSealProgress::LocalPending)
        );
        assert_eq!(h0.0.borrow_mut().stash.push_all(Vec::new(), originals), 0);
        for _ in 0..2 {
            assert_eq!(
                frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
                Ok(QuantumSealProgress::AwaitFutureInput)
            );
        }
        frame
            .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
            .unwrap_or_else(|(_, reason)| {
                panic!("exact original pending continuation: {reason:?}")
            });
    }
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        claims
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
}

#[test]
fn joint_s1only_unbound_subject_keeps_conservative_image_scope() {
    use crate::semantics_objects::journal::JournalGap;
    // This helper checks the genuine refusal of a late provider without a key:
    // bind_admitted_key refused before that exact key could be inserted.
    let PendingH3Scene {
        mut fixture,
        mut frame,
        child_c: _child_c,
        ..
    } = pending_h3_with_sibling(true, true, &BirthFault);
    let failure = frame.original_failures_for_test().next().unwrap();
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    let affected = targets
        .iter()
        .find(|target| failure.affects_domain(target.bootstrap().domain()))
        .copied()
        .unwrap();
    for target in &targets {
        let binding = fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(target.caller())
            .unwrap();
        let same_image = binding.image().task_cookie == 71;
        assert_eq!(
            failure.affects_domain(target.bootstrap().domain()),
            same_image
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .proof_refused_for_test(target.bootstrap().proof()),
            same_image
        );
    }
    let work = failure.effects.effects.len() + targets.len();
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
    for _ in 0..work {
        if frame.negative_effects_complete_for_test(affected.bootstrap().domain()) == Some(true) {
            break;
        }
        fixture.deliver_one_work(&mut frame);
    }
    let mut ports = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    assert_eq!(
        frame.defer_pending_h3(&mut ports, &fixture.scene.real.lane),
        Ok(QuantumSealProgress::AwaitFutureInput)
    );
    frame
        .finish_pending_h3(&mut ports, &fixture.scene.real.lane)
        .unwrap_or_else(|(_, reason)| {
            panic!("conservative original pending continuation: {reason:?}")
        });
}

#[test]
fn joint_s1only_exact_subject_preserves_preexisting_image_taint() {
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let targets = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_feed_targets()
        .collect::<Vec<_>>();
    let healthy = targets
        .iter()
        .copied()
        .find(|target| {
            fixture
                .scene
                .real
                .scene
                .coordinator
                .semantic_bindings()
                .get(target.caller())
                .unwrap()
                .pin()
                .pid()
                == fixture._child.id()
        })
        .unwrap();
    let child = OwnedStoppedChild::new();
    let caller = fixture.scene.real.bind(
        child.id(),
        ImageIdentity {
            task_cookie: 74,
            exec_id: 0,
        },
        0,
    );
    let (begin, _) = fixture
        .scene
        .encoded(std::process::id(), 0, "C_SignInit", 2);
    // A genuine duplicate START taints the old image before the unrelated
    // exact subject is disposed, without adding an ordinary A return to
    // this batch's ownership and delivery obligations.
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    fixture.scene.drain.source_mut().push_record(begin.to_vec());
    fixture.scene.push(fixture._child.id(), 0, "C_SignInit", 2);
    fixture.scene.push(child.id(), 0, "C_SignInit", 1);
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(child.id(), caller, &[0]);
    fixture.scene.prepare_batch(batch, 2);
    let raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original independent image taint: {reason:?}"));
    let (healthy_at, healthy_claim) = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .unwrap();
    assert_eq!(healthy_at, 3);
    assert_eq!(healthy_claim, Ok(healthy.bootstrap().proof()));
    let (at, proof) = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .unwrap();
    assert_eq!(at, 4);
    let proof = proof.expect("the unrelated S1Only subject has its retained exact key");
    assert!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .is_none()
    );
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    let mut frame = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let original = frame.original_failures_for_test().next().unwrap();
    assert_eq!(original.gap, JournalGap::ImageTainted);
    assert!(original.affects_proof_for_test(&proof));
    for target in &targets {
        let binding = fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(target.caller())
            .unwrap();
        assert_eq!(
            original.affects_domain(target.bootstrap().domain()),
            binding.image().task_cookie == 71
        );
    }
    assert_original_resource_loss_scope(&fixture, &mut frame, &targets, proof);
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
    let physical_counts = resource_fixture_physical_api_counts(&fixture);
    let association_owners = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .keyuse_for_test()
        .open()
        .clone();
    fixture.finish_bounded_batch(frame, false);
    assert_original_resource_loss_terminal(&fixture, &targets, proof, caller);
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .open(),
        &association_owners,
        "loss delivery preserves the exact independent ordinary S1 operation identity and ticket"
    );
    assert_eq!(
        resource_fixture_physical_api_counts(&fixture),
        physical_counts,
        "semantic history loss never relabels or drops original physical API returns"
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .feed_mode_for_test(healthy.id()),
        Some(crate::semantics_key_use::FeedMode::S1Only)
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(proof)
    );
    fixture.scene.assert_claims(&[]);
    finish_resource_subject_operation(&mut fixture, child.id(), caller);
}

fn resource_fixture_physical_api_counts(
    fixture: &CanonicalFanoutScene,
) -> Vec<(RegistryInstanceId, Option<u64>)> {
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| (record.id, record.api_returns))
        .collect()
}

fn prepare_disposing_s1_batch(
    scene: &mut JointScene,
    count: usize,
    grant: &SessionDrainGrant,
) -> IngestedRaw {
    let raw = scene.prepare(count);
    let coordinator = &mut scene.real.scene.coordinator;
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &scene.producers,
            grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("actual terminal batch ingestion: {reason:?}"));
    let mut claims = 0;
    while let Some((_, proof)) = coordinator
        .claim_next_prepared_admission(&scene.producers, &ingested)
        .unwrap()
    {
        proof.expect("the completed original retains its actual key-era");
        claims += 1;
    }
    assert_eq!(claims, count);
    let mut staged = 0;
    while coordinator
        .stage_next_prepared_admission_with_disposition(&scene.producers, &mut ingested)
        .unwrap()
    {
        staged += 1;
    }
    assert_eq!(staged, count);
    assert!(coordinator.finish_prepared_semantic_batch(&scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    ingested
}

fn assert_live_sign_associations(
    registry: &crate::discovery::caller_registry::CallerRegistry,
    expected: &[RegistryInstanceId],
) {
    let mut actual = registry
        .keyuse_for_test()
        .open()
        .iter()
        .map(|((instance, _operation), association)| {
            assert_eq!(*instance, association.instance);
            assert_eq!(association.category, "sign");
            assert_eq!(association.mechanism, Some(0x000d));
            let record = registry
                .instance_semantic_edges()
                .find(|record| record.id == *instance)
                .unwrap();
            assert_eq!(
                record
                    .semantics
                    .as_ref()
                    .unwrap()
                    .active_summary()
                    .iter()
                    .map(|(_, _, count)| *count)
                    .sum::<u64>(),
                1,
                "this exact association still has its original live S1 operation"
            );
            *instance
        })
        .collect::<Vec<_>>();
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    assert!(registry.keyuse_for_test().refused_opens().is_empty());
}

fn assert_original_resource_loss_scope(
    fixture: &CanonicalFanoutScene,
    frame: &mut IngestedJointQuantum,
    targets: &[JointFeedTarget],
    exact: JournalDomainProof,
) {
    use crate::semantics_key_use::SealFailureDisposition;
    use crate::semantics_objects::journal::JournalGap;
    assert!(frame.audit_for_test().resource_refused_for_test());
    let originals = frame.original_failures_for_test().collect::<Vec<_>>();
    assert_eq!(originals.len(), 2);
    assert_eq!(originals[0].gap, JournalGap::ImageTainted);
    assert_eq!(originals[1].gap, JournalGap::ResourceUnavailable);
    assert!(originals[1].affects_proof_for_test(&exact));
    let disjoint = targets
        .iter()
        .find(|target| !originals[0].affects_domain(target.bootstrap().domain()))
        .unwrap();
    for target in targets {
        assert!(originals[1].affects_domain(target.bootstrap().domain()));
        assert_eq!(
            frame
                .audited_failure_for_test(target.bootstrap().domain())
                .unwrap()
                .disposition(),
            SealFailureDisposition::HistoryLoss
        );
    }
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_history_targets()
            .all(|(target, _)| target.bootstrap().proof() != exact),
        "the new S1Only subject has no invented selected H9 history"
    );
    frame.assert_resource_disposition_provenance_for_test(disjoint.bootstrap().domain());
}

fn assert_original_resource_loss_terminal(
    fixture: &CanonicalFanoutScene,
    targets: &[JointFeedTarget],
    exact: JournalDomainProof,
    subject: CallerId,
) {
    use crate::semantics_key_use::FeedMode;
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 0);
    for target in targets {
        assert_eq!(
            coordinator.registry().feed_mode_for_test(target.id()),
            Some(FeedMode::S1Only)
        );
        let feed = fixture
            .feeds()
            .into_iter()
            .find(|feed| feed.id == target.id())
            .unwrap();
        assert!(feed.degraded);
        assert_eq!(feed.staged, 0);
    }
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .proof_refused_for_test(exact)
    );
    let subject_id = coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == subject)
        .unwrap()
        .id;
    assert_live_sign_associations(coordinator.registry(), &[subject_id]);
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test(),
        [0, 0, 0, 0, 1],
        "only this exact live ordinary S1 operation keeps association custody"
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            .0,
        0
    );
}

fn finish_resource_subject_operation(
    fixture: &mut CanonicalFanoutScene,
    pid: u32,
    caller: CallerId,
) {
    let subject = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == caller)
        .unwrap()
        .id;
    let before = fixture.s1_counts(subject);
    assert_eq!(before.4, 1);
    fixture.scene.push(pid, 0, "C_SignFinal", 2);
    let ingested = prepare_disposing_s1_batch(&mut fixture.scene, 1, &fixture.grant);
    let mut terminal = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    {
        let ports = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        terminal.bind_targets(&ports).unwrap();
    }
    fixture.finish_bounded_batch(terminal, false);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert!(coordinator.registry().keyuse_for_test().open().is_empty());
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test(),
        [0; 5]
    );
    let after = fixture.s1_counts(subject);
    assert_eq!(after.0, before.0 + 1);
    assert_eq!(after.2, before.2 + 1);
    assert_eq!(after.4, 0);
}
