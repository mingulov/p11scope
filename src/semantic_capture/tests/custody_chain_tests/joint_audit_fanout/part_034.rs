
/// A refused first claim keeps its incarnation S1 and names why: an
/// observed New candidate is never dropped without a disclosure. Same
/// shape as `joint_birth_first_refused_claim_blocks_later_same_key_original`.
#[test]
fn joint_birth_refused_claim_discloses_retained_s1() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, attached, _) =
        prepared_birth_with_claim_predecessor(1, true, false, true);
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(staged_birth_refusals(coordinator).is_empty());
    let charged = coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    let claims = coordinator
        .joint_capture()
        .adapter()
        .invocation_claims_for_test();
    let roles = coordinator.joint_capture().ledger().roles_for_test();
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a refused first claim cannot consume New"),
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
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        charged,
        "the temporary paid association is released before disclosure returns"
    );
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test(),
        claims,
        "refusal leaves the original successful sibling claim owned"
    );
    assert_eq!(coordinator.joint_capture().ledger().roles_for_test(), roles);
    assert_eq!(
        staged_birth_refusals(coordinator),
        ["joint_birth_claim_ClaimsExhausted"],
        "the refused claim is disclosed exactly once"
    );
    let repeated = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a repeated decision cannot consume New"),
        )
        .unwrap();
    assert_eq!(repeated.installed, 0);
    assert_eq!(
        staged_birth_refusals(coordinator),
        ["joint_birth_claim_ClaimsExhausted"],
        "births_decided prevents a duplicate disclosure"
    );
    assert_eq!(
        coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        charged
    );
    coordinator.dispose_prepared_claims_s1();
    while coordinator.stage_next_prepared_admission(false, true) {}
    assert!(coordinator.finish_prepared_semantic_batch(&scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut scene.real.lane))
        .unwrap();
    assert_eq!(coordinator.registry().joint_feeds(), 0);
    assert_eq!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.api_returns)
            .collect::<Vec<_>>(),
        [Some(2)],
        "both original calls retain their S1 API counts"
    );
    assert_eq!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
            .map(|gap| gap.reason.as_str())
            .collect::<Vec<_>>(),
        ["joint_birth_claim_ClaimsExhausted"],
        "the disclosure publishes with the S1 facts"
    );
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
    let mut ports = coordinator.joint_frame_ports(&scene.producers).unwrap();
    frame.bind_targets(&ports).unwrap();
    frame
        .finish_frame(&mut ports)
        .unwrap_or_else(|(_, reason)| panic!("the absorbed quantum finishes clean: {reason:?}"));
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
        claims,
        "the absorb preserves the refused claim's owned original"
    );
}

#[test]
fn joint_birth_install_refuses_same_quantum_sibling_witness() {
    use crate::discovery::caller_registry::instance_input::JointReceiptInstallRefusal;
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, _ingested, attached, _) = prepared_birth_originals(1, true, false);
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
    let nested = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .owned_storage_bytes()
        .unwrap();
    let reserve = scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_storage_reserver();
    let mut births = RetainedJointBirths::new();
    let slot = births
        .reserve_for(&reserve, nested)
        .unwrap_or_else(|_| panic!("actual witness allocation is paid before New moves"));
    let mut current = scene
        .real
        .scene
        .coordinator
        .take_prepared_current_for_birth_test()
        .unwrap();
    assert_eq!(current.len(), 1);
    let candidate = current
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("one actual collected New"));
    assert!(inputs.iter().all(|input| {
        input
            .collected_origin()
            .unwrap()
            .in_quantum(candidate.quantum)
    }));
    while scene
        .real
        .scene
        .coordinator
        .stage_next_prepared_admission(false, true)
    {}
    assert!(
        scene
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&scene.real.lane)
    );
    let before = scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .ledger()
        .roles_for_test();
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], attached.generation());
    let mut rows = NativeBirthRows { row, control };
    let h3 = scene.real.scene.coordinator.reference_h3_audit_state();
    // Bind the actual existing namespace; this borrow neither takes H3 nor
    // constructs evidence. The final port then splits those exact producers.
    scene
        .real
        .scene
        .coordinator
        .session_h3_finalizer(&scene.producers)
        .unwrap();
    assert_eq!(scene.real.scene.coordinator.reference_h3_audit_state(), h3);
    let mut ports = scene
        .real
        .scene
        .coordinator
        .joint_frame_ports(&scene.producers)
        .unwrap();
    let (registry, owner, bindings, _, _) = ports.split();
    let token = registry
        .reserve_admitted_joint_receipt(&inputs[0])
        .unwrap_or_else(|reason| panic!("original reservation: {reason:?}"));
    let binding = bindings.get(inputs[1].journal_binding().3).unwrap();
    let proof = owner.adapter().invocation_claims_for_test().1[1].1;
    let witness = {
        let mut h0 = scene.real.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *h0;
        capture
            .validate_birth_candidate(io, &candidate, false)
            .unwrap();
        capture
            .finish_birth(
                candidate,
                None,
                &inputs[1],
                binding,
                &attached,
                &proof,
                owner.adapter(),
                &mut rows,
            )
            .unwrap()
    };
    let token = match token.install(&inputs[0], &witness) {
        Err((token, JointReceiptInstallRefusal::ReceiptMismatch)) => token,
        _ => {
            panic!("same-quantum same-key sibling witness must not authorize the reserved original")
        }
    };
    assert!(matches!(
        token.install(&inputs[1], &witness),
        Err((_, JointReceiptInstallRefusal::SubjectMismatch))
    ));
    assert!(registry.pending_joint_receipts_for_test().is_empty());
    assert_eq!(owner.ledger().roles_for_test(), before);
    slot.retain(witness);
}

struct DisposedMustNotReadBirth;
impl crate::semantics_objects::journal::joint_audit::JointBirthEvidenceSource
    for DisposedMustNotReadBirth
{
    fn take_for(
        &mut self,
        _: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        _: &SemanticCallerBinding,
 _cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<
        crate::semantics_objects::journal::SessionBirthEvidence,
        crate::attach::BirthObservationRefusal,
    > {
        panic!("disposed provenance cannot enter a positive seal or native birth read")
    }
    fn read_pass_over(&self) -> bool {
        false
    }
}

/// Read the same real native health cell that Capture::raise_fault changes.
struct DisposedNativeFault(SharedH0);
impl crate::semantics_objects::journal::FaultEpoch for DisposedNativeFault {
    fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
        let value = self
            .0
            .0
            .borrow()
            .io
            .script
            .fault_cell
            .load(std::sync::atomic::Ordering::SeqCst);
        if value > u64::from(u32::MAX) {
            Err(crate::semantics_objects::journal::FaultReadError::Saturated)
        } else {
            Ok(value)
        }
    }
}

fn finish_disposed_negative_frame(
    fixture: &mut CanonicalFanoutScene,
    frame: IngestedJointQuantum,
    fault: &impl crate::semantics_objects::journal::FaultEpoch,
) {
    finish_original_negative_frame(
        &mut fixture.scene.real.scene.coordinator,
        &fixture.scene.producers,
        frame,
        fault,
    );
}

fn finish_original_negative_frame<Source: crate::discovery::caller_registry::ProcessSource>(
    coordinator: &mut crate::discovery::engine::inventory_coordinator::InventoryCoordinator<Source>,
    producers: &SessionDrainProducers,
    mut frame: IngestedJointQuantum,
    fault: &impl crate::semantics_objects::journal::FaultEpoch,
) {
    let mut births = DisposedMustNotReadBirth;
    let mut ports = coordinator.joint_frame_ports(producers).unwrap();
    frame.bind_targets(&ports).unwrap();
    let mut finished = false;
    for _ in 0..256 {
        frame.seal_next(&mut ports, &mut births, fault).unwrap();
        assert!(frame.active_seal_for_test().is_none());
        let mut work = 1;
        let mut diagnosis =
            crate::semantics_objects::journal::joint_audit::DeliverDiagnosis::default();
        if matches!(
            frame
                .deliver_next_bounded(&mut ports, &mut work, &mut diagnosis)
                .unwrap(),
            QuantumSealProgress::Complete | QuantumSealProgress::AwaitFutureInput
        ) {
            finished = true;
            break;
        }
    }
    assert!(
        finished,
        "a qualified negative-only frame must make finite progress"
    );
    frame
        .finish_frame(&mut ports)
        .unwrap_or_else(|(_, reason)| panic!("original negative consumers: {reason:?}"));
}

#[test]
fn joint_birth_full_registration_table_refuses_before_new() {
    use crate::inventory_semantics::RetainedJointBirths;
    // Two already-committed real incarnations leave no slot for C, even
    // though the pending grant table itself is empty.
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(2);
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let caller = fixture.scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(pid, caller, &[0]);
    fixture.scene.prepare_batch(batch, 1);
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
        .unwrap_or_else(|(_, reason)| panic!("same original C input: {reason:?}"));
    assert!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .unwrap()
            .1
            .is_ok()
    );
    assert!(
        coordinator
            .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
            .unwrap()
            .is_none()
    );
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &fixture.scene.producers,
            &mut births,
            |_, _, _, _, _, _| {
                panic!("a full actual registration table must refuse before consuming New/native")
            },
        )
        .unwrap();
    assert_eq!(result.installed, 0);
    assert!(
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty()
    );
    assert!(
        coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .any(|receipt| receipt.image().task_cookie == 73 && receipt.birth.is_some())
    );
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    assert_eq!(coordinator.registry().joint_feeds(), 2);
    assert!(
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .is_empty()
    );
    let mut frame = coordinator
        .audit_ingested_quantum(
            ingested,
            &fixture.scene.producers,
            &fixture.attached,
            &BirthFault,
        )
        .unwrap_or_else(|(_, reason)| {
            panic!("capacity negative remains with the original audit: {reason:?}")
        });
    {
        let ports = coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    fixture.finish_bounded_batch(frame, false);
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
        2
    );
}

/// A full registration table keeps the newcomer S1 and names why. Same
/// shape as `joint_birth_full_registration_table_refuses_before_new`.
#[test]
fn joint_birth_full_registration_table_discloses_retained_s1() {
    use crate::inventory_semantics::RetainedJointBirths;
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(2);
    let child = OwnedStoppedChild::new();
    let pid = child.id();
    let caller = fixture.scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    let raw = fixture.scene.collect_with_fault(&BirthFault);
    fixture.scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = fixture.scene.real.tick();
    fixture.scene.admit_providers(pid, caller, &[0]);
    fixture.scene.prepare_batch(batch, 1);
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
        .unwrap_or_else(|(_, reason)| panic!("same original C input: {reason:?}"));
    while coordinator
        .claim_next_prepared_admission(&fixture.scene.producers, &ingested)
        .unwrap()
        .is_some()
    {}
    assert!(staged_birth_refusals(coordinator).is_empty());
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &fixture.scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a full registration table refuses before New"),
        )
        .unwrap();
    assert_eq!(result.installed, 0);
    // Controller ruling (transient capacity re-offer): this
    // Capacity refusal installed no grant, so it defers for a
    // bounded re-offer instead of landing as a permanent
    // refusal. The deferred gap names the delay exactly once.
    assert_eq!(result.reoffers.len(), 1);
    assert!(staged_birth_refusals(coordinator).is_empty());
    let deferred: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        deferred,
        ["joint_birth_deferred_registration_Capacity"],
        "the deferred registration is disclosed exactly once"
    );
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.scene.producers, &mut ingested)
        .unwrap()
    {}
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.scene.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.scene.real.lane))
        .unwrap();
    assert_eq!(coordinator.registry().joint_feeds(), 2);
    let mut frame = coordinator
        .audit_ingested_quantum(
            ingested,
            &fixture.scene.producers,
            &fixture.attached,
            &BirthFault,
        )
        .unwrap_or_else(|(_, reason)| {
            panic!("capacity negative remains with the original audit: {reason:?}")
        });
    {
        let ports = coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
    }
    fixture.finish_bounded_batch(frame, false);
}

/// A birth refused only for transient registration capacity is
/// deferred, not final: the disposition names the key for a
/// bounded re-offer, the staged gap reads as a delay under the
/// deferred subject, and no permanent refusal is recorded. When
/// the re-offer budget is spent, the exhausted disclosure lands
/// the original refusal exactly once under the retained-S1
/// subject.
#[test]
fn joint_birth_transient_capacity_defers_for_reoffer() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _attached, _) = prepared_birth_originals(1, false, false);
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .reference_instance_limit(0);
    let mut births = RetainedJointBirths::new();
    let result = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a capacity-refused registration refuses before New"),
        )
        .unwrap();
    assert_eq!(result.installed, 0);
    assert_eq!(
        result.reoffers.len(),
        1,
        "the transiently refused birth is named for re-offer"
    );
    let reoffer = &result.reoffers[0];
    assert_eq!(reoffer.image.task_cookie, 71);
    assert_eq!(reoffer.file, 0);
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        staged_birth_refusals(coordinator).is_empty(),
        "no permanent refusal is recorded for a deferred birth"
    );
    let deferred: Vec<String> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        deferred,
        ["joint_birth_deferred_registration_Capacity"],
        "the delay is a counted, named gap"
    );
    coordinator.disclose_birth_reoffer_exhausted(reoffer);
    assert_eq!(
        staged_birth_refusals(coordinator),
        ["joint_birth_registration_Capacity"],
        "budget exhaustion lands the original refusal exactly once"
    );
}

/// Batch-wide transient deferral skips births that already hold
/// a healthy Joint feed: re-offering them would evict a feed
/// that never failed. The unheld control proves the arm fires
/// and re-offers (caller-less, with the counted delay gap); the
/// Joint-held duplicate is skipped and no delay is disclosed.
#[test]
fn joint_birth_batch_deferral_skips_healthy_joint_feeds() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstance;
    use crate::inventory_semantics::RetainedJointBirths;
    use crate::semantics_objects::journal::BirthKind;
    for joint in [false, true] {
        let (mut scene, ingested, attached, _) = prepared_birth_originals(1, false, false);
        let coordinator = &mut scene.real.scene.coordinator;
        let (key, caller) = {
            let batch = coordinator.prepared_semantic_batch().unwrap();
            let input = batch.admissions().next().expect("one admission");
            (input.instance_key_for_test(), input.journal_binding().3)
        };
        if joint {
            let proof = {
                coordinator
                    .prepared_semantic_batch()
                    .unwrap()
                    .claims()
                    .map(|(_, result)| *result)
                    .next()
                    .expect("one claim")
                    .expect("claim ok")
            };
            let receipt =
                BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, attached.generation());
            assert!(
                coordinator
                    .registry_mut()
                    .install_joint_receipt(key.clone(), receipt),
                "the grant installs"
            );
            coordinator
                .registry_mut()
                .note_instance(AdmittedInstance::scripted(key, caller));
            coordinator.registry_mut().publish();
            assert_eq!(
                coordinator.registry().joint_feeds(),
                1,
                "the duplicate's feed is installed Joint"
            );
        }
        coordinator
            .registry()
            .clamp_semantic_resource_room_for_test(0);
        let mut births = RetainedJointBirths::new();
        let result = coordinator
            .decide_joint_births(
                &ingested,
                &scene.producers,
                &mut births,
                |_, _, _, _, _, _| panic!("batch-wide deferral decides before any consume"),
            )
            .unwrap();
        assert_eq!(result.installed, 0);
        let deferred: Vec<String> = coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, _)| subject == "Joint birth deferred; retained S1 until re-offer")
            .map(|(_, reason)| reason)
            .collect();
        if joint {
            assert!(
                result.reoffers.is_empty(),
                "a healthy Joint duplicate is never re-offered"
            );
            assert!(
                staged_birth_refusals(coordinator).is_empty(),
                "no permanent refusal for a skipped duplicate"
            );
            assert!(
                deferred.is_empty(),
                "no delay is disclosed when nothing was delayed"
            );
        } else {
            assert_eq!(
                result.reoffers.len(),
                1,
                "the control batch defers its birth"
            );
            let reoffer = &result.reoffers[0];
            assert!(
                reoffer.caller.is_none(),
                "batch-wide re-offers name no caller"
            );
            assert_eq!(reoffer.image.task_cookie, 71);
            assert_eq!(reoffer.file, 0);
            assert!(
                staged_birth_refusals(coordinator).is_empty(),
                "no permanent refusal for a deferred birth"
            );
            assert_eq!(
                deferred,
                ["joint_birth_deferred_resource_capacity: 1 calls of 1 processes"],
                "the association-storage delay is a counted gap"
            );
        }
    }
}

/// An empty Births pass (no birth-bearing offers) still runs the
/// pass epilogue: it flushes a pending loss-window outage and
/// sweeps expired taints, instead of bypassing both.
#[test]
fn joint_loss_window_empty_pass_flushes_pending_outage_and_sweeps() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let coordinator = &mut scene.real.scene.coordinator;
    // A two-pass outage pends: predecessor + capacity, 4 refused.
    let causes = [
        "joint_birth_predecessor_first".to_string(),
        "joint_birth_registration_Capacity".to_string(),
    ];
    coordinator.pose_joint_loss_window_for_test(0, 2, &causes);
    coordinator.pose_joint_loss_window_for_test(0, 2, &causes);
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (2, 4),
        "the outage pends before the empty pass"
    );
    // One taint expires on this pass's clock.
    let adapter = coordinator.joint_capture_mut().adapter_mut();
    adapter.taint_image_for_test((4242, 4242));
    for _ in 0..crate::semantics_objects::journal::TAINT_TTL_PASSES {
        adapter.tick_fallback_backoff();
    }
    // Empty the receipts: the pass decides nothing.
    let taken = coordinator
        .take_prepared_current_for_birth_test()
        .expect("the batch carries receipts before the take");
    assert!(!taken.is_empty(), "the take removes the batch's offers");
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("an empty pass decides before any consume"),
        )
        .expect("an empty pass decides");
    assert_eq!(result.installed, 0, "an empty pass installs nothing");
    assert!(
        result.reoffers.is_empty(),
        "an empty pass re-offers nothing"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (0, 0),
        "the empty pass flushed the outage"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one flush row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity"),
        "the flush keeps both causes: {}",
        windows[0]
    );
    assert!(windows[0].contains("w=1"), "first window: {}", windows[0]);
    assert!(windows[0].contains("n=4"), "four refused: {}", windows[0]);
    let expiries = staged_taint_expiries(coordinator);
    assert_eq!(expiries.len(), 1, "the empty pass sweeps: {expiries:?}");
    assert!(
        expiries[0].contains("pruned=0"),
        "nothing claimed the foreign image: {}",
        expiries[0]
    );
}

/// An unlinked Births pass still runs the pass epilogue: it
/// flushes a pending loss-window outage and sweeps expired taints.
/// The unlinked drops themselves stay out of the window (counted
/// exactly in the funnel beside the once-per-lane disclosure), so
/// the pass never accumulates.
#[test]
fn joint_loss_window_unlinked_pass_flushes_pending_outage_and_sweeps() {
    use crate::inventory_semantics::RetainedJointBirths;
    let (mut scene, ingested, _, _) = prepared_birth_originals(1, false, false);
    let domain = scene.real.lane.domain();
    // The drain cut's events share the producers' allocation (the
    // cells-test unlinked recipe), so owner validation passes and
    // the pass reaches the unlinked guard instead of ForeignCapture.
    let events = scene
        .drain
        .consumption_cut()
        .expect("the drain holds a cut")
        .events()
        .clone();
    scene.producers = SessionDrainProducers::test_pair_unlinked(domain, events);
    let coordinator = &mut scene.real.scene.coordinator;
    let causes = [
        "joint_birth_predecessor_first".to_string(),
        "joint_birth_registration_Capacity".to_string(),
    ];
    coordinator.pose_joint_loss_window_for_test(0, 2, &causes);
    coordinator.pose_joint_loss_window_for_test(0, 2, &causes);
    let adapter = coordinator.joint_capture_mut().adapter_mut();
    adapter.taint_image_for_test((4242, 4242));
    for _ in 0..crate::semantics_objects::journal::TAINT_TTL_PASSES {
        adapter.tick_fallback_backoff();
    }
    let mut births = RetainedJointBirths::new();
    let result = coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("an unlinked pass decides before any consume"),
        )
        .expect("an unlinked pass decides");
    assert_eq!(result.installed, 0, "an unlinked pass installs nothing");
    assert!(
        result.reoffers.is_empty(),
        "an unlinked pass re-offers nothing"
    );
    assert_eq!(
        coordinator.joint_loss_window_pending_for_test(),
        (0, 0),
        "the unlinked pass flushed without accumulating"
    );
    let windows = staged_window_losses(coordinator);
    assert_eq!(windows.len(), 1, "one flush row: {windows:?}");
    assert!(
        windows[0].contains("predecessor_Capacity") && windows[0].contains("n=4"),
        "the flush keeps the linked-era outage: {}",
        windows[0]
    );
    assert_eq!(
        staged_taint_expiries(coordinator).len(),
        1,
        "the unlinked pass sweeps"
    );
}
