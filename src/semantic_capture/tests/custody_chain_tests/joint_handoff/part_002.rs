
struct JointScene {
    real: RealScene,
    producers: SessionDrainProducers,
    drain: EventDrain<ScriptedRecords>,
    attached: Option<crate::attach::AttachedSemanticSet>,
}

/// Preserve the existing refusal/retry selector and its assertions, now with
/// the original collected ingestion rather than an independent stopped adapter.
pub(super) fn claim_refusal_and_staging_regression() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw = fixture.prepare(2);
    fixture.assert_claims(&[]);
    let (ingested, _) = fixture.ingest(raw);
    let (adapter, model) = fixture.real.scene.coordinator.joint_capture_mut().parts();
    let _ = adapter.stop(model);
    let coordinator = &mut fixture.real.scene.coordinator;
    for ordinal in [1, 2] {
        assert_eq!(
            coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap(),
            Some((ordinal, Err(AttestationRefusal::Stopped)))
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            (0, vec![])
        );
        if ordinal == 1 {
            assert!(
                !coordinator.stage_next_prepared_admission(false, true),
                "all sibling claim decisions precede any original staging move"
            );
        }
    }
    for _ in 0..2 {
        assert!(
            coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test(),
            (0, vec![])
        );
    }
    assert!(!coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    assert!(coordinator.stage_next_prepared_admission(false, true));
    assert!(!coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    assert!(coordinator.stage_next_prepared_admission(false, true));
    assert!(!coordinator.stage_next_prepared_admission(false, true));
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    assert_eq!(operation_edge_rows(&fixture.real.scene)[0].0, Some(2));
}

/// Ordinary rows without journal rows: the strict driver still refuses
/// `Admission` (no H8 subject exists for the admission), but staging
/// skips the disposition and stages S1 directly.
#[test]
fn joint_h8_absent_s1only_stages_without_disposition() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    let descriptors = publish_object_descriptors();
    for sequence in 1..=2u64 {
        let (_, end) = fixture.encoded(pid, 0, "C_SignInit", sequence);
        let payload = match decode_journal_record(&end, &descriptors) {
            Some(JournalRecord::End(end)) => end.payload_base(),
            other => panic!("the shaped END decodes: {other:?}"),
        };
        fixture
            .drain
            .source_mut()
            .push_record(record_bytes(&payload));
    }
    let raw = fixture.prepare(2);
    let (mut ingested, _) = fixture.ingest(raw);
    let coordinator = &mut fixture.real.scene.coordinator;
    while coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested)
        .unwrap()
        .is_some()
    {}
    let input = {
        let (prepared, _) = coordinator.prepared_joint_parts().unwrap();
        assert!(
            prepared
                .admissions()
                .next()
                .unwrap()
                .joint_resource_origin()
                .is_none(),
            "bare ordinary rows carry no H8 association"
        );
        prepared.admissions().next().unwrap().clone()
    };
    {
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        let refusal = match ingested.disposition_s1only_original(
            owner.adapter_mut(),
            &fixture.producers,
            &input,
        ) {
            Ok(_) => panic!("no H8 subject exists for a bare ordinary row"),
            Err(refusal) => refusal,
        };
        assert_eq!(refusal, RawQuantumRefusal::Admission);
        assert_eq!(refusal.code(), "Admission");
    }
    let mut staged = 0;
    while coordinator
        .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested)
        .unwrap()
    {
        staged += 1;
    }
    assert_eq!(staged, 2);
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
}

/// (claim incarnations, staging results, (incarnations, quarantine ends),
/// claims this batch left on incarnation 0 after staging).
type QuarantineEndBatch = (
    Vec<u32>,
    Vec<Result<bool, RawQuantumRefusal>>,
    (u64, u64),
    usize,
);

/// Claims the adapter holds on incarnation 0.
fn predecessor_claims(adapter: &crate::semantics_objects::journal::JournalAdapter) -> usize {
    adapter
        .invocation_claims_for_test()
        .1
        .iter()
        .filter(|(_, proof)| proof.incarnation_for_test() == 0)
        .count()
}

/// A claim the adapter refused, in the claim incarnation list.
const REFUSED_CLAIM: u32 = u32::MAX;

/// How the binding's only key is taken out before the second quantum.
#[derive(Clone, Copy, PartialEq)]
enum QuarantineEndPose {
    /// The key stays live.
    Live,
    /// A capable doom of the key before the batch.
    Doom,
    /// The key stays live; the image taints mid-scan, after the
    /// batch's first claim.
    TaintAfterFirstClaim,
    /// A capable doom, and the image also taints mid-scan.
    DoomThenTaintAfterFirstClaim,
}

/// (case, pose, order, claim incarnations, (incarnations, quarantine ends)).
type QuarantineEndCase<'a> = (
    &'a str,
    QuarantineEndPose,
    &'a [&'a str],
    &'a [u32],
    (u64, u64),
);

/// One quantum after the binding's only key is posed out (`pose`): the
/// second quantum's calls in `order` (each `C_GenerateKey` carries its
/// own post-fence object proof), claimed and staged through the real
/// claim scan and staging disposition. Returns each claim's
/// incarnation in H0 order, the staging results, the adapter's
/// (incarnations, quarantine ends) re-entry counts, and how many of
/// this batch's claims still sit on incarnation 0 after staging.
fn quarantine_end_batch(pose: QuarantineEndPose, order: &[&str]) -> QuarantineEndBatch {
    let (mut fixture, mut ingested2, before) = quarantine_end_claimed(pose, order);
    let coordinator = &mut fixture.real.scene.coordinator;
    let claims: Vec<u32> = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(_, claim)| {
            claim
                .as_ref()
                .map_or(REFUSED_CLAIM, |proof| proof.incarnation_for_test())
        })
        .collect();
    let mut staged = Vec::new();
    loop {
        let step = coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2);
        let more = step == Ok(true);
        staged.push(step);
        if !more {
            break;
        }
    }
    let counts = coordinator.joint_capture().adapter().joint_reentry_counts();
    let left = predecessor_claims(coordinator.joint_capture().adapter()).saturating_sub(before);
    (
        claims,
        staged,
        (counts.incarnations, counts.quarantine_ends),
        left,
    )
}

/// The scene of [`quarantine_end_batch`] after the second quantum's
/// real claim scan: the fixture, its ingested quantum, and the
/// incarnation-0 claim count before the scan.
fn quarantine_end_claimed(
    pose: QuarantineEndPose,
    order: &[&str],
) -> (JointScene, IngestedRaw, usize) {
    let mut fixture = JointScene::from_held(
        HeldProviders::with_functions(1, &["C_SignInit", "C_GenerateKey"]),
        None,
    );
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(
        proof.incarnation_for_test(),
        0,
        "the first key is incarnation 0"
    );
    if matches!(
        pose,
        QuarantineEndPose::Doom | QuarantineEndPose::DoomThenTaintAfterFirstClaim
    ) {
        assert!(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .pose_capable_doom_for_test(proof),
            "the tracked key dooms"
        );
    }
    for (index, name) in order.iter().enumerate() {
        let sequence = 2 + index as u64;
        match *name {
            "C_GenerateKey" => fixture.push_object(pid, 0, name, sequence),
            _ => fixture.push(pid, 0, name, sequence),
        }
    }
    let raw2 = fixture.prepare(order.len());
    let (ingested2, _) = fixture.ingest(raw2);
    let coordinator = &mut fixture.real.scene.coordinator;
    let before = predecessor_claims(coordinator.joint_capture().adapter());
    let mut steps = 0usize;
    while coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .unwrap()
        .is_some()
    {
        steps += 1;
        if steps == 1
            && matches!(
                pose,
                QuarantineEndPose::TaintAfterFirstClaim
                    | QuarantineEndPose::DoomThenTaintAfterFirstClaim
            )
        {
            let image = image(7);
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .taint_image_for_test((image.task_cookie, image.exec_id));
        }
    }
    (fixture, ingested2, before)
}

/// The scene of [`quarantine_end_claimed`] with shaped calls: each
/// second-quantum call names its function and, optionally, an explicit
/// return code (pushed with its object tail). The fixture holds two
/// more functions than the shared helper (a destroy or an explicit-rv
/// use can bind the dead predecessor). A copy: the shared helper cannot
/// take shaped calls without changing its callers.
fn quarantine_end_claimed_shaped(
    pose: QuarantineEndPose,
    calls: &[(&str, Option<u64>)],
) -> (JointScene, IngestedRaw, usize) {
    let mut fixture = JointScene::from_held(
        HeldProviders::with_functions(
            1,
            &[
                "C_SignInit",
                "C_GenerateKey",
                "C_CreateObject",
                "C_DestroyObject",
            ],
        ),
        None,
    );
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(
        proof.incarnation_for_test(),
        0,
        "the first key is incarnation 0"
    );
    if matches!(
        pose,
        QuarantineEndPose::Doom | QuarantineEndPose::DoomThenTaintAfterFirstClaim
    ) {
        assert!(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .pose_capable_doom_for_test(proof),
            "the tracked key dooms"
        );
    }
    for (index, (name, rv)) in calls.iter().enumerate() {
        let sequence = 2 + index as u64;
        match (*name, *rv) {
            (_, Some(rv)) => fixture.push_object_with_rv(pid, 0, name, sequence, rv),
            ("C_GenerateKey", None) | ("C_DestroyObject", None) => {
                fixture.push_object(pid, 0, name, sequence)
            }
            (_, None) => fixture.push(pid, 0, name, sequence),
        }
    }
    let raw2 = fixture.prepare(calls.len());
    let (ingested2, _) = fixture.ingest(raw2);
    let coordinator = &mut fixture.real.scene.coordinator;
    let before = predecessor_claims(coordinator.joint_capture().adapter());
    let mut steps = 0usize;
    while coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .unwrap()
        .is_some()
    {
        steps += 1;
        if steps == 1
            && matches!(
                pose,
                QuarantineEndPose::TaintAfterFirstClaim
                    | QuarantineEndPose::DoomThenTaintAfterFirstClaim
            )
        {
            let image = image(7);
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .taint_image_for_test((image.task_cookie, image.exec_id));
        }
    }
    (fixture, ingested2, before)
}

/// Prepare this scene's births with the real native closure, like the
/// birth-reservation twins. Returns the disposition plus each installed
/// witness's (image, file slot). A macro (not a helper): the
/// disposition type stays behind its module.
macro_rules! prepare_births {
    ($fixture:expr, $ingested:expr, $attached:expr) => {{
        use crate::inventory_semantics::RetainedJointBirths;
        use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
        let mut births = RetainedJointBirths::new();
        let h0 = $fixture.real.h0.clone();
        let publisher = NativePublisher::build();
        let disposition = $fixture
            .real
            .scene
            .coordinator
            .decide_joint_births(
                $ingested,
                &$fixture.producers,
                &mut births,
                |offer, absence, input, binding, proof, adapter| {
                    let candidate = offer.take();
                    // A READY marker row: the re-minted observation
                    // births through the exec-marker arm.
                    let (row, control, _) =
                        publisher.publish_stamped(&["0", "1"], $attached.generation());
                    let mut rows = NativeBirthRows { row, control };
                    let mut owned = h0.0.borrow_mut();
                    let super::HeldH0 { capture, io, .. } = &mut *owned;
                    capture.validate_birth_candidate(io, &candidate, false)?;
                    let witness = capture.finish_birth(
                        candidate, absence.as_ref(), input, binding, $attached, proof, adapter, &mut rows,
                    )?;
                    Ok(witness)
                },
            )
            .unwrap();
        let installed: Vec<_> = births
            .ready_for_test()
            .map(|witness| {
                (
                    witness.candidate.receipt.image(),
                    witness.candidate.receipt.endpoint().file_slot,
                )
            })
            .collect();
        (disposition, installed)
    }};
}

/// A deferred quarantine-end birth recovers on the next batch: the
/// second quantum's first call of the binding is the dead
/// predecessor's, so its birth defers with a re-offer instead of
/// binding the dead key; executing that re-offer evicts and re-mints
/// the observation, and the third quantum binds a fresh key whose
/// birth installs with its grant held and no mismatch. The first offer
/// is posed (a real offer's capture and cut, re-quantumed: the binding
/// ended its retry with real routed calls, and evicting for a real
/// re-mint would reset the router state its mint reads); every path
/// under test is shipped code, no diagnostic build.
#[test]
fn joint_quarantine_end_deferred_birth_installs_on_next_batch() {
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    // Exec 0: the re-minted birth installs through the exec-marker arm,
    // whose READY marker names this exec.
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    let caller = fixture.bind(pid, image, &[0]);
    let attached = audit_handoff::attachment(&mut fixture);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    // q1 establishes the key.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    let first_offer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .birth_for_test()
        .expect("the fresh sighting offers a birth");
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(proof.incarnation_for_test(), 0);
    // No commit: the key must stay unregistered so the re-offer arms
    // instead of declining to protect a registered feed.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof),
        "the tracked key dooms"
    );
    // q2: the use runs before the proof, so the binding's first call is
    // the predecessor's and the birth defers with a re-offer. The offer
    // is posed (the binding ended its retry with real routed calls);
    // only its quantum is fresh.
    fixture.push(pid, 0, "C_SignInit", 2);
    fixture.push_object(pid, 0, "C_GenerateKey", 3);
    let raw2 = fixture.prepare(2);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    assert_eq!(claim_incarnations(&fixture), [0, 1]);
    let quantum = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .collected_origin()
        .expect("the use has an origin")
        .quantum_for_test();
    fixture
        .real
        .scene
        .coordinator
        .inject_current_birth_for_test(0, (first_offer.0, first_offer.1, quantum));
    let (births2, installed2) = prepare_births!(fixture, &ingested2, &attached);
    assert_eq!(births2.installed, 0, "the predecessor-first birth defers");
    assert!(installed2.is_empty(), "nothing installed while deferred");
    assert_eq!(births2.reoffers.len(), 1, "the deferral re-offers");
    let reoffer = &births2.reoffers[0];
    assert_eq!(reoffer.caller, Some(caller));
    assert_eq!(reoffer.image, image);
    assert_eq!(reoffer.file, 0);
    assert_eq!(
        gap_count(&fixture, "joint_birth_predecessor_first"),
        1,
        "the deferral names its gap"
    );
    stage_all(&mut fixture, &mut ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    // Execute q2's own re-offer: the observation re-arms, so q3
    // re-mints the birth.
    let armed = fixture
        .real
        .scene
        .coordinator
        .joint_birth_funnel()
        .reoffer_armed;
    let mut reoffers = births2.reoffers;
    let reoffer = reoffers.pop().expect("q2 re-offered");
    let evicted = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
    };
    assert!(evicted, "the re-offer re-arms the observation");
    // The eviction arms a one-observation cooldown; consuming it stands
    // in for the cooldown-sinking re-observation, so the next scan
    // re-mints.
    assert!(
        fixture
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .take_birth_reoffer_cooldown_for_test(image, 0),
        "the cooldown consumes exactly once"
    );
    fixture
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .mark_admitted_for(image, 0);
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        armed + 1,
        "the armed re-offer counts"
    );
    // q3: the evicted observation re-mints, so this call binds a fresh
    // key whose birth installs.
    fixture.push(pid, 0, "C_SignInit", 4);
    let raw3 = fixture.prepare(1);
    let (mut ingested3, _) = fixture.ingest(raw3);
    claim_all(&mut fixture, &ingested3);
    assert_eq!(claim_incarnations(&fixture), [0]);
    {
        let coordinator = &fixture.real.scene.coordinator;
        let proof = coordinator
            .prepared_semantic_batch()
            .unwrap()
            .claims()
            .next()
            .and_then(|(_, claim)| claim.as_ref().ok().cloned())
            .expect("q3 claimed");
        assert!(
            !coordinator
                .joint_capture()
                .adapter()
                .predecessor_claimed(&proof),
            "the fresh key is live: no predecessor above it"
        );
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .filter(|receipt| receipt.birth_quantum().is_some())
            .count(),
        1,
        "the re-minted birth rides q3's receipt"
    );
    let (births3, installed3) = prepare_births!(fixture, &ingested3, &attached);
    assert_eq!(births3.installed, 1, "the re-minted birth installs");
    assert!(
        births3.reoffers.is_empty(),
        "nothing left to re-offer: {:?}",
        births3.reoffers.len()
    );
    assert_eq!(
        installed3.as_slice(),
        [(image, 0)],
        "the install lands where the re-offer pointed"
    );
    stage_all(&mut fixture, &mut ingested3);
    finish_and_commit(&mut fixture);
    assert_eq!(
        gap_count(&fixture, "joint_birth_original_mismatch"),
        0,
        "the installed birth keeps its grant"
    );
    assert_eq!(
        gap_count(&fixture, "joint_birth_predecessor_first"),
        1,
        "no second deferral: only the quarantine batch deferred"
    );
}

/// The latest attested claim proof by incarnation: the key the next
/// batch's re-doom targets.
fn latest_claim_proof(
    fixture: &JointScene,
) -> crate::semantics_objects::journal::JournalDomainProof {
    fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .filter_map(|(_, claim)| claim.as_ref().ok().cloned())
        .max_by_key(|proof| proof.incarnation_for_test())
        .expect("at least one attested claim")
}
