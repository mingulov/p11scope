
#[test]
fn joint_birth_reservation_keeps_original_until_one_install() {
    use crate::inventory_semantics::RetainedJointBirths;

    for refuse_storage in [false, true] {
        let (mut scene, mut ingested, attached, _grant) = prepared_birth_originals(2, false, false);
        let original_claims = scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .map(|(ordinal, result)| (ordinal, *result))
            .collect::<Vec<_>>();
        assert_eq!(original_claims.len(), 2);
        assert!(original_claims.iter().all(|(_, result)| result.is_ok()));
        let canonical_claims = scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert_eq!(canonical_claims.0, 2);
        let original_new = scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .map(|receipt| {
                receipt
                    .birth
                    .as_ref()
                    .map(|(capture, _, raw)| (*capture, *raw))
            })
            .collect::<Vec<_>>();
        assert!(original_new.iter().all(Option::is_some));
        let inputs = scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admissions()
            .cloned()
            .collect::<Vec<_>>();
        let original_roles = scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test();
        let reserve = scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        let hold = refuse_storage.then(|| {
            let snapshot = scene
                .real
                .scene
                .coordinator
                .registry()
                .semantic_resource_snapshot();
            reserve
                .reserve(snapshot.limit_bytes - snapshot.charged_bytes)
                .unwrap()
        });
        let mut births = RetainedJointBirths::new();
        let h0 = scene.real.h0.clone();
        let publisher = NativePublisher::build();
        let mut native_calls = 0;
        let mut native_rows = Vec::new();
        let disposition = scene
            .real
            .scene
            .coordinator
            .decide_joint_births(
                &ingested,
                &scene.producers,
                &mut births,
                |offer, absence, input, binding, proof, adapter| {
                    let candidate = offer.take();
                    native_calls += 1;
                    let (row, control, _) =
                        publisher.publish_stamped(&["0", "0"], attached.generation());
                    let mut rows = NativeBirthRows { row, control };
                    let mut owned = h0.0.borrow_mut();
                    let HeldH0 { capture, io, .. } = &mut *owned;
                    capture.validate_birth_candidate(io, &candidate, false)?;
                    let witness = capture.finish_birth(
                        candidate, absence.as_ref(), input, binding, &attached, proof, adapter, &mut rows,
                    )?;
                    native_rows.push((witness.receipt().domain(), rows));
                    Ok(witness)
                },
            )
            .unwrap();
        assert_eq!(native_calls, if refuse_storage { 0 } else { 2 });
        assert_eq!(disposition.installed, native_calls);
        assert_eq!(births.as_slice().len(), native_calls);
        if !refuse_storage {
            assert!(
                !scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .origin_grant_keys_for_test()
                    .is_empty(),
                "the storage installs synced the origin set"
            );
        }
        assert!(
            scene
                .real
                .scene
                .coordinator
                .registry()
                .origin_grant_set_matches_for_test(),
            "the origin set tracks the grant map after installs"
        );
        if refuse_storage {
            assert!(
                scene
                    .real
                    .scene
                    .coordinator
                    .prepared_semantic_batch()
                    .unwrap()
                    .current_receipts()
                    .iter()
                    .map(|receipt| receipt
                        .birth
                        .as_ref()
                        .map(|(capture, _, raw)| (*capture, *raw)))
                    .collect::<Vec<_>>()
                    == original_new,
                "capacity refusal must retain the actual original New before any native consumption"
            );
        }
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .prepared_semantic_batch()
                .unwrap()
                .claims()
                .map(|(ordinal, result)| (ordinal, *result))
                .collect::<Vec<_>>(),
            original_claims
        );
        let grants = scene
            .real
            .scene
            .coordinator
            .registry()
            .pending_joint_receipts_for_test();
        assert_eq!(grants.len(), native_calls);
        for (origin, proof) in &grants {
            assert!(
                inputs
                    .iter()
                    .any(|input| input.collected_origin() == Some(*origin)
                        && proof.matches_admitted(input))
            );
        }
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
        drop(hold);
        let retry = scene
            .real
            .scene
            .coordinator
            .decide_joint_births(
                &ingested,
                &scene.producers,
                &mut births,
                |_, _, _, _, _, _| {
                    panic!("a decided original may never consume New or read native twice")
                },
            )
            .unwrap();
        assert_eq!(retry.installed, 0);
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            canonical_claims
        );
        assert!(
            scene
                .real
                .scene
                .coordinator
                .registry()
                .pending_joint_receipts_for_test()
                == grants
        );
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
        scene
            .real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
            .unwrap();
        assert_eq!(
            scene.real.scene.coordinator.registry().joint_feeds(),
            native_calls
        );
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .registry()
                .instance_semantic_edges()
                .count(),
            2
        );
        if !refuse_storage {
            crate::discovery::caller_registry::instance_input::joint_grant_post_removal_growth_probe_for_test(*births.ready_for_test().next().unwrap().receipt());
        }
        let frame = scene
            .real
            .scene
            .coordinator
            .audit_ingested_quantum(ingested, &scene.producers, &attached, &BirthFault)
            .unwrap_or_else(|(_, reason)| panic!("actual original first audit: {reason:?}"));
        finish_reserved_birth_frame(&mut scene, &attached, &births, &mut native_rows, frame);
        assert_eq!(
            scene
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
            native_calls
        );
        scene.assert_claims(&[]);
        assert_eq!(
            scene
                .real
                .scene
                .coordinator
                .joint_capture()
                .ledger()
                .roles_for_test()[..4],
            [0, 0, 0, 0]
        );
    }
}

fn finish_reserved_birth_frame(
    scene: &mut JointScene,
    attached: &crate::attach::AttachedSemanticSet,
    births: &crate::inventory_semantics::RetainedJointBirths,
    rows: &mut [(crate::semantics_objects::ObjectDomain, NativeBirthRows)],
    frame: IngestedJointQuantum,
) {
    use crate::semantics_objects::journal::joint_audit::JointBirthEvidenceSource;
    struct Reads<'a>(&'a mut dyn JointBirthEvidenceSource);
    impl JointBirthEvidenceSource for Reads<'_> {
        fn take_for(
            &mut self,
            target: &JointFeedTarget,
            binding: &SemanticCallerBinding,
 cut: crate::semantics_objects::journal::SealCut,
        ) -> Result<SessionBirthEvidence, BirthObservationRefusal> {
            self.0.take_for(target, binding, cut)
        }
        fn read_pass_over(&self) -> bool {
            self.0.read_pass_over()
        }
    }
    struct Fault<'a>(&'a dyn crate::semantics_objects::journal::FaultEpoch);
    impl crate::semantics_objects::journal::FaultEpoch for Fault<'_> {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            self.0.fault_epoch()
        }
    }
    let expected_reads = rows.len();
    let mut owned = scene.real.h0.0.borrow_mut();
    let HeldH0 {
        capture, io, stash, ..
    } = &mut *owned;
    let reads = Cell::new((0, 0));
    let mut native = HeldCommitNative {
        io,
        rows: rows
            .iter_mut()
            .map(|(domain, rows)| (*domain, rows))
            .collect(),
        reads: &reads,
    };
    let native = RefCell::new(&mut native);
    crate::inventory_semantics::with_joint_commit_io_for_births_test(
        capture,
        stash,
        &scene.producers,
        attached,
        births,
        &native,
        |io| {
            let (_, births, fault) = io.into_parts();
            let mut births = Reads(births);
            let fault = Fault(fault);
            let mut frame = Some(frame);
            let mut ports = scene
                .real
                .scene
                .coordinator
                .joint_frame_ports(&scene.producers)
                .unwrap();
            frame.as_mut().unwrap().bind_targets(&ports).unwrap();
            let mut complete = false;
            for _ in 0..256 {
                let held = frame.as_mut().unwrap();
                held.seal_next(&mut ports, &mut births, &fault).unwrap();
                let mut work = 1;
                let mut diagnosis =
                    crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
                if held
                    .deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
                    .unwrap()
                    == QuantumSealProgress::Complete
                {
                    complete = true;
                    break;
                }
            }
            assert!(
                complete,
                "actual first Joint calls reduce through the paid original witness table"
            );
            frame
                .take()
                .unwrap()
                .finish_frame(&mut ports)
                .unwrap_or_else(|(_, reason)| {
                    panic!("first original terminal disposition: {reason:?}")
                });
        },
    )
    .unwrap();
    assert_eq!(
        reads.get().0,
        expected_reads,
        "each original selected domain rechecks the same live native source once"
    );
}

#[test]
fn joint_birth_skips_a_plain_s1_admission_without_a_claim() {
    use crate::discovery::caller_registry::instance_input::PlainS1Cause;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_plain_s1_birth_originals(1, false);
    let prepared = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let retained = prepared
        .admissions()
        .next()
        .expect("the retained admission stays prepared");
    assert!(retained.plain_s1(), "the observed call is kept as plain S1");
    assert_eq!(
        retained.plain_s1_cause(),
        Some(PlainS1Cause::Unclaimable),
        "the misaligned original cannot be certified"
    );
    let caller = retained.journal_binding().3;
    let mut births = RetainedJointBirths::new();
    let mut native_calls = 0;
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| {
                native_calls += 1;
                panic!("a plain-S1 admission binds no birth")
            },
        )
        .unwrap();
    assert_eq!(
        (native_calls, disposition.installed, births.as_slice().len()),
        (0, 0, 0),
        "no birth is bound to the retained admission"
    );
    let gaps = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test();
    let birth_gaps = gaps
        .iter()
        .filter(|gap| gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect::<Vec<_>>();
    assert_eq!(
        birth_gaps.len(),
        1,
        "the receipt still discloses its one per-key refusal"
    );
    assert_eq!(birth_gaps[0].caller, Some(caller));
    assert_eq!(
        birth_gaps[0].reason, "joint_birth_no_admission",
        "a plain-S1 admission offers no claim, not a missing one"
    );
}

#[test]
fn joint_birth_reservation_refuses_foreign_or_late_subject() {
    use crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, mut ingested, attached, _grant) = prepared_birth_originals(1, true, false);
    let inputs = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .cloned()
        .collect::<Vec<_>>();
    assert!(inputs[0].collected_origin() != inputs[1].collected_origin());
    let (mut foreign, _frame) = CanonicalFanoutScene::first_publication_with_functions(
        1,
        &["C_CreateObject", "C_SignInit"],
        PublicationReceipts::All,
    );
    let token = scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reserve_admitted_joint_receipt(&inputs[0])
        .unwrap_or_else(|reason| panic!("original reservation: {reason:?}"));
    let token = match token.install(&inputs[1], &foreign.births[0].1) {
        Err((token, JointReceiptInstallRefusal::SubjectMismatch)) => token,
        _ => panic!("same-key sibling position must not consume the original reservation"),
    };
    let token = match token.install(&inputs[0], &foreign.births[0].1) {
        Err((token, JointReceiptInstallRefusal::ReceiptMismatch)) => token,
        _ => panic!("a genuine foreign receipt must not authorize this original"),
    };
    drop(token);
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty()
    );
    let h0 = scene.real.h0.clone();
    let publisher = NativePublisher::build();
    let mut native_calls = 0;
    let mut births = RetainedJointBirths::new();
    let result = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |offer, absence, input, binding, proof, adapter| {
                let candidate = offer.take();
                native_calls += 1;
                let (row, control, _) =
                    publisher.publish_stamped(&["0", "0"], attached.generation() + 1);
                let mut rows = NativeBirthRows { row, control };
                let mut owned = h0.0.borrow_mut();
                let HeldH0 { capture, io, .. } = &mut *owned;
                capture.validate_birth_candidate(io, &candidate, false)?;
                let refused = capture.finish_birth(
                    candidate, absence.as_ref(), input, binding, &attached, proof, adapter, &mut rows,
                );
                assert!(
                    refused.is_err(),
                    "the actual wrong native generation must refuse"
                );
                refused
            },
        )
        .unwrap();
    assert_eq!(
        (native_calls, result.installed, births.as_slice().len()),
        (1, 0, 0)
    );
    scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("native refusal is final S1, never a late upgrade"),
        )
        .unwrap();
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
    scene
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .reserve_admitted_joint_receipt(&inputs[0])
            .is_err()
    );
    assert_eq!(scene.real.scene.coordinator.registry().joint_feeds(), 0);

    // A callback can return another real witness; the owner must rejoin the
    // exact original candidate/allocation before installing or retaining it.
    let (mut other, other_ingested, _, _) = prepared_birth_originals(1, false, false);
    let mut foreign_witness = Some(foreign.births.swap_remove(0).1);
    let mut retained = RetainedJointBirths::new();
    let refused = other
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &other_ingested,
            &other.producers,
            &mut retained,
            |_, _, _, _, _, _| Ok(foreign_witness.take().unwrap()),
        )
        .unwrap();
    assert_eq!(refused.installed, 0);
    assert!(retained.as_slice().is_empty());
    assert!(
        other
            .real
            .scene
            .coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty()
    );
    other
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &other_ingested,
            &other.producers,
            &mut retained,
            |_, _, _, _, _, _| panic!("foreign witness refusal cannot recreate the local New"),
        )
        .unwrap();

    let (stopped, _, _, _) = prepared_birth_originals(1, true, true);
    let claims = stopped
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(ordinal, result)| (ordinal, *result))
        .collect::<Vec<_>>();
    assert!(matches!(
        claims.as_slice(),
        [(1, Ok(_)), (2, Err(AttestationRefusal::Stopped))]
    ));
}

#[test]
fn joint_birth_first_refused_claim_blocks_later_same_key_original() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, attached, _) =
        prepared_birth_with_claim_predecessor(1, true, false, true);
    let coordinator = &mut scene.real.scene.coordinator;
    let claims = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(at, result)| (at, *result))
        .collect::<Vec<_>>();
    assert!(matches!(
        claims.as_slice(),
        [(1, Err(AttestationRefusal::ClaimsExhausted)), (2, Ok(_))]
    ));
    let invocation = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    assert_eq!(invocation.0, 1);
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| {
                panic!("a later successful sibling cannot consume the first original's New")
            },
        )
        .unwrap();
    assert_eq!(result.installed, 0);
    assert!(births.as_slice().is_empty());
    assert!(
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty()
    );
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .filter(|receipt| receipt.birth.is_some())
            .count(),
        1
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert_eq!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .map(|(at, result)| (at, *result))
            .collect::<Vec<_>>(),
        claims
    );
    // A has no physical BEGIN/END. Preserve direct S1 and settle the held B
    // only through an actual later native fault, never a fabricated terminal.
    coordinator.dispose_prepared_claims_s1();
    while coordinator.stage_next_prepared_admission(false, true) {}
    assert!(coordinator.finish_prepared_semantic_batch(&scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert_eq!(coordinator.registry().joint_feeds(), 0);
    scene
        .real
        .h0
        .0
        .borrow()
        .io
        .script
        .fault_cell
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let fault = DisposedNativeFault(scene.real.h0.clone());
    let mut frame = coordinator
        .audit_ingested_quantum(ingested, &scene.producers, &attached, &fault)
        .unwrap_or_else(|(_, reason)| panic!("original disclosed fault: {reason:?}"));
    assert!(
        frame.failure_for_test().is_none(),
        "the disclosed fault absorbs; no failure is recorded"
    );
    let diagnosis = coordinator.joint_capture().adapter().joint_void_diagnosis();
    assert_eq!(
        (
            diagnosis.audit_fault_absorbed_chain,
            diagnosis.audit_fault_absorbed_reread,
            diagnosis.void_audit
        ),
        (0, 1, 0),
        "the disclosed move absorbs as reread without voiding"
    );
    let mut ports = coordinator.joint_frame_ports(&scene.producers).unwrap();
    frame.bind_targets(&ports).unwrap();
    if frame.finish_frame(&mut ports).is_err() {
        panic!("the absorbed quantum finishes clean");
    }
    // No void runs, so the open call keeps its H8Open custody through
    // the finish instead of releasing it in a void wipe.
    assert_eq!(
        coordinator.joint_capture().ledger().roles_for_test()[..4],
        [0, 1, 0, 0]
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        invocation,
        "the absorb preserves the refused claim's owned original"
    );
}

/// The staged retained-S1 birth disclosures, in stage order.
fn staged_birth_refusals<Source: crate::discovery::caller_registry::ProcessSource>(
    coordinator: &crate::discovery::engine::inventory_coordinator::InventoryCoordinator<Source>,
) -> Vec<String> {
    coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .collect()
}

/// The staged loss-window rows, in stage order.
fn staged_window_losses<Source: crate::discovery::caller_registry::ProcessSource>(
    coordinator: &crate::discovery::engine::inventory_coordinator::InventoryCoordinator<Source>,
) -> Vec<String> {
    coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth unavailable; retained S1")
        .map(|(_, reason)| reason)
        .filter(|reason| reason.starts_with("joint_window_loss_"))
        .collect()
}

/// The staged batch-wide deferral rows, in stage order.
fn staged_deferred_losses<Source: crate::discovery::caller_registry::ProcessSource>(
    coordinator: &crate::discovery::engine::inventory_coordinator::InventoryCoordinator<Source>,
) -> Vec<String> {
    coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
        .map(|(_, reason)| reason)
        .collect()
}

/// The staged taint-expiry rows, in stage order.
fn staged_taint_expiries<Source: crate::discovery::caller_registry::ProcessSource>(
    coordinator: &crate::discovery::engine::inventory_coordinator::InventoryCoordinator<Source>,
) -> Vec<String> {
    let subject = crate::inventory_present::JOINT_TAINT_EXPIRED_SUBJECT;
    coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(row_subject, _)| row_subject == subject)
        .map(|(_, reason)| reason)
        .collect()
}
