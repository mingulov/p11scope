
/// Catches a second domain's real late broad loss becoming visible after an
/// intermediate positive revision, or skipping earlier already-delivered heads.
#[test]
fn joint_second_domain_fault_is_invisible_until_fanout() {
    use crate::inventory_present::Presentation;
    let (mut fixture, original) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let old_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let old_text = format!("{:?}", fixture.published_before);
    let fault = FrameFault::clean();
    let mut frame = Some(original);
    let mut first_reduced = false;
    for _ in 0..64 {
        let mut remaining = 1;
        assert!(
            fixture
                .publication_step(&mut frame, &fault, &mut remaining)
                .unwrap()
                .is_none()
        );
        fixture.assert_publication_hidden(old_revision);
        let reduced = fixture.feeds().iter().map(|feed| feed.reduced).sum::<u64>();
        assert!(
            reduced <= 1,
            "one service slice cannot silently replay the next domain"
        );
        if reduced == 1 {
            first_reduced = true;
            break;
        }
    }
    assert!(first_reduced);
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
        1,
        "the first actual seal creates live history"
    );
    assert_eq!(grown.objects[0].lifetime, Lifetime::Live);
    fault.epoch.set(1);
    let receipt = fixture.complete_publication(&mut frame, &fault, old_revision);
    assert_eq!(receipt.registry_published, old_revision + 1);
    assert_eq!(format!("{:?}", fixture.published_before), old_text);
    let coordinator = &fixture.scene.real.scene.coordinator;
    let history = coordinator.joint_capture().model().project();
    assert_eq!(
        history.object(grown.objects[0].id).unwrap().lifetime,
        Lifetime::Live,
        "the absorbed move retires nothing"
    );
    let feeds = fixture.feeds();
    assert_eq!(
        feeds.iter().map(|feed| feed.reduced).sum::<u64>(),
        2,
        "both domains reduce; the absorbed fault disturbs neither"
    );
    assert_eq!(feeds.iter().map(|feed| feed.disposed).sum::<u64>(), 0);
    assert!(
        feeds
            .iter()
            .all(|feed| !feed.fallback && !feed.degraded && feed.staged == 0),
        "the absorb leaves every feed Joint with nothing staged"
    );
    assert!(Presentation::try_capture(coordinator, "system", 1, 3, 1).is_ok());
    fixture.scene.assert_claims(&[]);
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..4],
        [0, 0, 0, 0]
    );
    assert_eq!(coordinator.reference_h3_audit_state(), (1, false));

    // A global FrameFault truthfully affects every retained key. A separate
    // genuine localized negative proves that disjoint proved domains survive.
    let (mut fixture, first) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let first_revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut Some(first), &BirthFault, first_revision);
    let before = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .model()
        .project();
    assert_eq!(before.objects.len(), 2);
    let raw_children = [OwnedStoppedChild::new(), OwnedStoppedChild::new()];
    let mut callers = Vec::new();
    for (offset, child) in raw_children.iter().enumerate() {
        let caller = fixture.scene.real.bind(
            child.id(),
            ImageIdentity {
                task_cookie: 73 + offset as u64,
                exec_id: 0,
            },
            0,
        );
        fixture.scene.push(child.id(), 0, "C_CreateObject", 1);
        callers.push(caller);
    }
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    for (child, caller) in raw_children.iter().zip(&callers) {
        fixture.scene.admit_providers(child.id(), *caller, &[0]);
    }
    let mut raw = fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .unwrap();
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    coordinator.stage_semantic_batch(batch);
    coordinator
        .prepare_joint_publication(
            false,
            &mut fixture.scene.real.lane,
            &mut raw,
            &fixture.scene.producers,
        )
        .unwrap();
    coordinator
        .prepare_staged_semantic_batch(&mut fixture.scene.real.lane, None)
        .unwrap();
    let mut ingested = raw
        .ingest(
            coordinator.joint_capture_mut().adapter_mut(),
            &fixture.scene.producers,
            &fixture.grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("original localized C/D input: {reason:?}"));
    let mut claims = Vec::new();
    while let Some((position, proof)) = coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
    {
        claims.push((position, proof.expect("genuine localized C/D claim")));
    }
    assert_eq!(
        claims
            .iter()
            .map(|(position, _)| *position)
            .collect::<Vec<_>>(),
        [3, 4]
    );
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    assert_eq!(roles[..4], [0, 2, 0, 0]);
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    let localized = acquire(&mut fixture.scene, ingested, &fixture.attached, &BirthFault);
    let failure = localized.failure_for_test().unwrap();
    assert_eq!(
        failure.gap,
        crate::semantics_objects::journal::JournalGap::DomainTainted
    );
    assert!(
        claims
            .iter()
            .all(|(_, proof)| failure.affects_proof_for_test(proof))
    );
    assert!(
        fixture
            .receipts()
            .iter()
            .all(|receipt| !failure.affects_domain(receipt.domain()))
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    fixture.complete_publication(&mut Some(localized), &BirthFault, revision);
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(coordinator.registry().joint_feeds(), 2);
    for caller in callers {
        let direct = coordinator
            .registry()
            .instance_semantic_edges()
            .find(|record| record.caller == caller)
            .unwrap();
        assert_eq!(
            coordinator.registry().feed_mode_for_test(direct.id),
            Some(crate::semantics_key_use::FeedMode::S1Only)
        );
        assert_eq!(fixture.s1_counts(direct.id), (1, 0, 0, 0, 0));
    }
    let after = coordinator.joint_capture().model().project();
    for object in &before.objects {
        assert_eq!(after.object(object.id).unwrap().lifetime, Lifetime::Live);
    }
    assert!(
        fixture
            .feeds()
            .iter()
            .all(|feed| !feed.degraded && !feed.fallback && feed.staged == 0)
    );
    assert!(Presentation::try_capture(coordinator, "system", 1, 4, 1).is_ok());
    fixture.scene.assert_claims(&[]);
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..4],
        [0, 0, 0, 0]
    );
}

struct CanonicalFanoutScene {
    scene: JointScene,
    attached: crate::attach::AttachedSemanticSet,
    births: Vec<(CallerId, RetainedBirthWitness, NativeBirthRows)>,
    grant: SessionDrainGrant,
    published_before: crate::inventory_present::Presentation,
    _child: OwnedStoppedChild,
}

impl CanonicalFanoutScene {
    /// Retain the actual collected New carried by a later stash merge. Its
    /// original cut/subject, not the current quantum number, authorizes birth.
    fn retain_collected_birth(
        &mut self,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        current: crate::semantic_capture::CurrentPartitionReceipt,
        proof: crate::semantics_objects::journal::JournalDomainProof,
    ) {
        let candidate = current.into_birth_candidate().unwrap_or_else(|_| {
            panic!("the original pending job must retain its actual collected New")
        });
        assert_eq!(candidate.receipt.image(), input.journal_binding().1);
        let publisher = NativePublisher::build();
        let (row, control, _) = publisher.publish_stamped(&["0", "0"], self.attached.generation());
        let mut rows = NativeBirthRows { row, control };
        let caller = input.journal_binding().3;
        let witness = {
            let mut h0 = self.scene.real.h0.0.borrow_mut();
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture
                .validate_birth_candidate(io, &candidate, false)
                .unwrap();
            capture
                .finish_birth(
                    candidate,
                    None,
                    input,
                    self.scene
                        .real
                        .scene
                        .coordinator
                        .semantic_bindings()
                        .get(caller)
                        .unwrap(),
                    &self.attached,
                    &proof,
                    self.scene.real.scene.coordinator.joint_capture().adapter(),
                    &mut rows,
                )
                .expect("the retained actual New and original subject authorize birth")
        };
        assert!(
            self.scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .install_joint_receipt(input.instance_key_for_test(), *witness.receipt(),)
        );
        self.births.push((caller, witness, rows));
    }

    fn prior_sealed() -> Self {
        Self::prior_sealed_with_providers(1)
    }

    fn prior_sealed_with_providers(providers: usize) -> Self {
        Self::prior_sealed_with_functions(
            providers,
            &[
                "C_CreateObject",
                "C_SignInit",
                "C_SignUpdate",
                "C_SignFinal",
            ],
        )
    }

    fn first_publication_with_functions(
        providers: usize,
        functions: &[&str],
        receipt_policy: PublicationReceipts,
    ) -> (Self, IngestedJointQuantum) {
        Self::first_publication_inputs(providers, functions, receipt_policy, true, false)
    }

    fn first_publication_inputs(
        providers: usize,
        functions: &[&str],
        receipt_policy: PublicationReceipts,
        joint_preparation: bool,
        probe_preparation_refusal: bool,
    ) -> (Self, IngestedJointQuantum) {
        Self::first_publication_inputs_at_start(
            providers,
            functions,
            receipt_policy,
            joint_preparation,
            probe_preparation_refusal,
            |_| (),
        )
        .0
    }

    fn first_publication_inputs_at_start<R>(
        providers: usize,
        functions: &[&str],
        receipt_policy: PublicationReceipts,
        joint_preparation: bool,
        probe_preparation_refusal: bool,
        observe: impl FnOnce(&mut JointScene) -> R,
    ) -> ((Self, IngestedJointQuantum), R) {
        let (held, attached) = HeldProviders::with_attachment(providers, functions);
        let mut scene = JointScene::from_held(held, Some(attached));
        let initial = observe(&mut scene);
        scene.real.h0.0.borrow_mut().io.script.local = 1;
        let child = OwnedStoppedChild::new();
        let first = scene.real.bind(
            std::process::id(),
            ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            0,
        );
        let second = scene.real.bind(
            child.id(),
            ImageIdentity {
                task_cookie: 72,
                exec_id: 0,
            },
            0,
        );
        let published_before = crate::inventory_present::Presentation::capture(
            &scene.real.scene.coordinator,
            "system",
            1,
            2,
            1,
        );
        // The first accepted H0 scan happens through the actual collected
        // quantum. A preliminary provider refresh would spend New too early.
        scene.push(std::process::id(), 0, "C_CreateObject", 1);
        scene.push(child.id(), 0, "C_CreateObject", 1);
        let raw = scene.collect_with_fault(&BirthFault);
        scene.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = scene.real.tick();
        scene.admit_providers(std::process::id(), first, &[0]);
        scene.admit_providers(child.id(), second, &[0]);
        let mut raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
        let coordinator = &mut scene.real.scene.coordinator;
        coordinator.stage_semantic_batch(batch);
        if joint_preparation {
            if probe_preparation_refusal {
                // Equal native IDs do not let another real Capture route or
                // restamp this already-collected original, even for a no-op.
                let mut owned = scene.real.h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                let mut foreign = SemanticCapture::in_domain(
                    scene.producers.native_domain(),
                    TickLimits::default(),
                )
                .unwrap();
                let before = (
                    capture.positions.next_token,
                    io.script.now,
                    io.script.raises,
                    io.script.health.len(),
                    raw.pending_h0_records(),
                );
                assert!(foreign.tick_collected_with(io, &mut raw).is_err());
                assert!(
                    foreign
                        .apply_physical_gaps_collected_with(io, Vec::new(), &mut raw)
                        .is_err()
                );
                assert_eq!(
                    (
                        capture.positions.next_token,
                        io.script.now,
                        io.script.raises,
                        io.script.health.len(),
                        raw.pending_h0_records(),
                    ),
                    before,
                    "foreign Capture refuses before routing or native audit"
                );
                capture.validate_collected_preparation(&raw).unwrap();
                drop(owned);
                let revision = coordinator.registry().published_revision();
                let roles = coordinator.joint_capture().ledger().roles_for_test();
                let snapshot = coordinator.registry().semantic_resource_snapshot();
                let hold = coordinator
                    .registry()
                    .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
                    .unwrap();
                assert!(
                    coordinator
                        .prepare_joint_publication(
                            false,
                            &mut scene.real.lane,
                            &mut raw,
                            &scene.producers
                        )
                        .is_err()
                );
                assert!(!coordinator.publication_pending());
                assert_eq!(coordinator.registry().published_revision(), revision);
                assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
                assert!(
                    coordinator.prepared_semantic_batch().is_none(),
                    "no admission was prepared on refusal"
                );
                drop(hold);
            }
            coordinator
                .prepare_joint_publication(false, &mut scene.real.lane, &mut raw, &scene.producers)
                .unwrap();
            let charged = coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes;
            coordinator
                .prepare_joint_publication(false, &mut scene.real.lane, &mut raw, &scene.producers)
                .unwrap();
            assert_eq!(
                coordinator
                    .registry()
                    .semantic_resource_snapshot()
                    .charged_bytes,
                charged,
                "same original preparation does not charge/repeat"
            );
        }
        coordinator
            .prepare_staged_semantic_batch(&mut scene.real.lane, None)
            .unwrap();
        assert_eq!(
            coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            2
        );
        let (mut ingested, _, grant) = scene.ingest_with_grant(raw);
        let admitted = {
            let (prepared, _) = scene.real.scene.coordinator.prepared_joint_parts().unwrap();
            prepared.admissions().cloned().collect::<Vec<_>>()
        };
        let current = scene
            .real
            .scene
            .coordinator
            .take_prepared_current_for_birth_test()
            .unwrap();
        assert_eq!(admitted.len(), 2);
        assert_eq!(current.len(), 2, "two actual collected New receipts");
        let mut claims = Vec::new();
        while let Some((position, proof)) = scene
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&scene.producers, &ingested)
            .unwrap()
        {
            claims.push((position, proof.expect("actual first key claim")));
        }
        assert_eq!(claims.len(), 2);
        let attached = attachment(&mut scene);
        assert!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .install_closure_grant(&SessionClosureGrant::observe(&attached)),
            "install the genuine current attachment before any birth attestation"
        );
        let publisher = NativePublisher::build();
        let mut births = Vec::new();
        for receipt in current {
            let candidate = receipt.into_birth_candidate().unwrap_or_else(|_| {
                panic!("provider admission must preserve the original collected New")
            });
            let input = admitted
                .iter()
                .find(|input| input.journal_binding().1 == candidate.receipt.image())
                .unwrap();
            let proof = claims
                .iter()
                .find(|(ordinal, _)| *ordinal == input.h0_ordinal())
                .unwrap()
                .1;
            let caller = input.journal_binding().3;
            let (row, control, _) = publisher.publish_stamped(&["0", "0"], attached.generation());
            let mut rows = NativeBirthRows { row, control };
            let mut h0 = scene.real.h0.0.borrow_mut();
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture
                .validate_birth_candidate(io, &candidate, false)
                .unwrap();
            let witness = capture
                .finish_birth(
                    candidate,
                    None,
                    input,
                    scene
                        .real
                        .scene
                        .coordinator
                        .semantic_bindings()
                        .get(caller)
                        .unwrap(),
                    &attached,
                    &proof,
                    scene.real.scene.coordinator.joint_capture().adapter(),
                    &mut rows,
                )
                .expect("the original actual New and native marker authorize this subject");
            assert_eq!(
                witness.receipt().closure_generation(),
                attached.generation()
            );
            births.push((caller, witness, rows));
        }
        assert_ne!(
            births[0].1.receipt().domain(),
            births[1].1.receipt().domain()
        );
        if let PublicationReceipts::Capacity(limit) = receipt_policy {
            scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .reference_instance_limit(limit);
        }
        let mut installed = 0;
        for (caller, witness, _) in &births {
            let input = admitted
                .iter()
                .find(|input| input.journal_binding().3 == *caller)
                .unwrap();
            if matches!(receipt_policy, PublicationReceipts::Missing) {
                continue;
            }
            let accepted = scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .install_joint_receipt(input.instance_key_for_test(), *witness.receipt());
            let expected = match receipt_policy {
                PublicationReceipts::All => true,
                PublicationReceipts::Capacity(limit) => installed < limit,
                PublicationReceipts::Missing => unreachable!(),
            };
            assert_eq!(accepted, expected, "actual grant capacity is respected");
            installed += usize::from(accepted);
        }
        if matches!(receipt_policy, PublicationReceipts::Capacity(_)) {
            // The exercised refusal is receipt installation. Restore the
            // ordinary instance cap so both genuine admissions still publish.
            scene
                .real
                .scene
                .coordinator
                .registry_mut()
                .reference_instance_limit(usize::MAX);
        }
        // Selection is settled before the actual disposition port: missing
        // grants must become S1Only negatives, never hidden by old staging.
        while scene
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&scene.producers, &mut ingested)
            .unwrap()
        {}
        assert!(
            scene
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&scene.real.lane)
        );
        let frame = acquire(&mut scene, ingested, &attached, &BirthFault);
        if matches!(receipt_policy, PublicationReceipts::All) {
            assert!(frame.failure_for_test().is_none());
        } else {
            assert_eq!(
                frame.failure_for_test().unwrap().gap,
                crate::semantics_objects::journal::JournalGap::DomainTainted
            );
        }
        (
            (
                Self {
                    scene,
                    attached,
                    births,
                    grant,
                    published_before,
                    _child: child,
                },
                frame,
            ),
            initial,
        )
    }

    fn prior_sealed_with_functions(providers: usize, functions: &[&str]) -> Self {
        Self::prior_sealed_with_functions_at_start(providers, functions, |_| ()).0
    }

    fn prior_sealed_with_functions_at_start<R>(
        providers: usize,
        functions: &[&str],
        observe: impl FnOnce(&mut JointScene) -> R,
    ) -> (Self, R) {
        let ((mut fixture, frame), initial) = Self::first_publication_inputs_at_start(
            providers,
            functions,
            PublicationReceipts::All,
            false,
            false,
            observe,
        );
        let Self {
            scene,
            attached,
            births,
            ..
        } = &mut fixture;
        scene
            .real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
            .unwrap();
        assert_eq!(scene.real.scene.coordinator.registry().joint_feeds(), 2);
        // Bootstrap the fixture with actual native rechecks and the SAME
        // acquired audit/model/ledger. Tests below exercise new frame delivery.
        for (caller, witness, rows) in births.iter_mut() {
            let fresh = {
                let mut h0 = scene.real.h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *h0;
                witness
                    .fresh_evidence_with(
                        io,
                        rows,
                        capture,
                        attached,
                        scene
                            .real
                            .scene
                            .coordinator
                            .semantic_bindings()
                            .get(*caller)
                            .unwrap(),
                    )
                    .unwrap()
            };
            let (adapter, model) = scene.real.scene.coordinator.joint_capture_mut().parts();
            let sealed = adapter
                .seal(
                    model,
                    frame.audit_for_test(),
                    witness.receipt(),
                    frame.frontier(),
                    &mut ScriptedBirthSource::once(fresh),
                    &BirthFault,
                )
                .expect("actual native birth seals original history on canonical owner");
            assert_eq!(sealed.prefix.settled().len(), 1);
            let id = scene
                .real
                .scene
                .coordinator
                .registry()
                .instance_semantic_edges()
                .find(|record| record.caller == *caller)
                .unwrap()
                .id;
            assert_eq!(
                scene
                    .real
                    .scene
                    .coordinator
                    .deliver_canonical_joint_seal_for_test(id, &sealed),
                crate::semantics_key_use::SealApplyOutcome::ReplayedOne
            );
        }
        drop(frame);
        let history = scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project();
        assert_eq!(history.objects.len(), 2);
        assert!(
            history
                .objects
                .iter()
                .all(|object| object.lifetime == Lifetime::Live)
        );
        (fixture, initial)
    }

    fn receipts(&self) -> Vec<BootstrapReceipt> {
        self.births
            .iter()
            .map(|(_, witness, _)| *witness.receipt())
            .collect()
    }
}
