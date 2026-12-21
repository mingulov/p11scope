
/// An orphaned predecessor still releases at staging: after a capable
/// doom, claim-store pressure prunes the pre-proof use's dead claim, so
/// its strict retirement reports `Orphaned`. Staging releases the exact
/// original instead and reduces the call as plain S1 under the orphan
/// gap; every step succeeds, no claim is left, and the successor's seal
/// never waits on the call.
#[test]
fn joint_quarantine_end_orphaned_predecessor_releases_and_counts_gap() {
    use crate::semantics_objects::journal::PredecessorRetireOutcome;
    use QuarantineEndPose::Doom;
    let (mut fixture, mut ingested2, before) =
        quarantine_end_claimed(Doom, &["C_SignInit", "C_GenerateKey"]);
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
    assert_eq!(claims, [0, 1], "the use binds the dead predecessor");
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    {
        let batch = coordinator.prepared_semantic_batch().unwrap();
        let admitted = batch.admission_at(0).expect("the use stages first").clone();
        let proof = batch
            .claims()
            .next()
            .and_then(|(_, claim)| claim.as_ref().ok().cloned())
            .expect("the use claimed");
        assert_eq!(
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .retire_predecessor_original(&admitted, &proof),
            PredecessorRetireOutcome::Orphaned,
            "no sole own claim survives the prune"
        );
    }
    let invocation = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .joint_resource_origin()
        .expect("the use names its original")
        .invocation();
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "precondition: the orphaned original is still retained"
    );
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
    assert_eq!(
        staged,
        [Ok(true), Ok(true), Ok(false)],
        "every staging step succeeds: {staged:?}"
    );
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    let registry = coordinator.registry();
    let staged_gaps = registry.staged_gaps_for_test();
    let orphans: Vec<_> = registry
        .gaps()
        .iter()
        .chain(staged_gaps.iter())
        .filter(|gap| gap.reason == "joint_predecessor_orphan_claim_history_loss")
        .collect();
    assert_eq!(
        orphans.len(),
        1,
        "the orphaned use counts exactly its own gap"
    );
    assert!(
        !coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "the release takes the orphaned original: no seal waits on it"
    );
    let left = predecessor_claims(coordinator.joint_capture().adapter()).saturating_sub(before);
    assert_eq!(left, 0, "no predecessor claim is left behind");
}

/// The retired twin of the orphan gap: without claim pressure the
/// pre-proof use retires under its sole own claim and counts the plain
/// predecessor gap, never the orphan gap.
#[test]
fn joint_quarantine_end_retired_predecessor_counts_predecessor_gap() {
    use QuarantineEndPose::Doom;
    let (mut fixture, mut ingested2, before) =
        quarantine_end_claimed(Doom, &["C_SignInit", "C_GenerateKey"]);
    let coordinator = &mut fixture.real.scene.coordinator;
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
    assert_eq!(staged, [Ok(true), Ok(true), Ok(false)]);
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    let registry = coordinator.registry();
    let staged_gaps = registry.staged_gaps_for_test();
    let count = |reason: &str| {
        registry
            .gaps()
            .iter()
            .chain(staged_gaps.iter())
            .filter(|gap| gap.reason == reason)
            .count()
    };
    assert_eq!(
        count("joint_predecessor_claim_history_loss"),
        1,
        "the retired use counts the predecessor gap"
    );
    assert_eq!(
        count("joint_predecessor_orphan_claim_history_loss"),
        0,
        "nothing orphaned without claim pressure"
    );
    let left = predecessor_claims(coordinator.joint_capture().adapter()).saturating_sub(before);
    assert_eq!(left, 0, "no predecessor claim is left behind");
}

/// The release refuses a mismatched proof: retiring (or releasing) the
/// predecessor-claimed admission under the successor's own proof fails
/// closed instead of filing the successor's call under the predecessor.
#[test]
fn joint_quarantine_end_orphan_release_refuses_mismatched_proof() {
    use crate::semantics_objects::journal::PredecessorRetireOutcome;
    use QuarantineEndPose::Doom;
    let (mut fixture, _, _) = quarantine_end_claimed(Doom, &["C_SignInit", "C_GenerateKey"]);
    let coordinator = &mut fixture.real.scene.coordinator;
    let (admitted, used, reborn) = {
        let batch = coordinator.prepared_semantic_batch().unwrap();
        let admitted = batch.admission_at(0).expect("the use stages first").clone();
        let mut proofs = batch
            .claims()
            .filter_map(|(_, claim)| claim.as_ref().ok().cloned());
        (
            admitted,
            proofs.next().expect("the use claimed"),
            proofs.next().expect("the proof claimed"),
        )
    };
    assert!(
        coordinator
            .joint_capture()
            .adapter()
            .predecessor_claimed(&used)
    );
    assert!(
        !coordinator
            .joint_capture()
            .adapter()
            .predecessor_claimed(&reborn)
    );
    assert_eq!(
        coordinator
            .joint_capture_mut()
            .adapter_mut()
            .retire_predecessor_original(&admitted, &reborn),
        PredecessorRetireOutcome::Orphaned,
    );
    assert!(
        !coordinator
            .joint_capture_mut()
            .adapter_mut()
            .release_orphaned_predecessor_original(&admitted, &reborn),
        "a mismatched proof never releases"
    );
}

/// An unreleasable orphan refuses the step instead of stranding the
/// seal: a predecessor-claimed destroy (a lifecycle function the release
/// never drops) with its dead claim pruned fails staging with
/// `Admission`, so the quantum abandons and the re-arm recovers it with
/// counted gaps. The input stays unretained: nothing is filed as plain
/// S1 past a refused release.
#[test]
fn joint_quarantine_end_orphaned_predecessor_refuses_unreleasable_step() {
    use QuarantineEndPose::Doom;
    let (mut fixture, mut ingested2, _) =
        quarantine_end_claimed_shaped(Doom, &[("C_DestroyObject", None), ("C_GenerateKey", None)]);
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
    assert_eq!(
        claims,
        [0, 1],
        "the destroy binds the dead predecessor without minting"
    );
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    assert_eq!(
        coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2),
        Err(RawQuantumRefusal::Admission),
        "the unreleasable orphan refuses the step"
    );
    assert!(
        !coordinator
            .prepared_semantic_batch()
            .unwrap()
            .admission_at(0)
            .expect("the destroy stages first")
            .plain_s1(),
        "nothing is filed as plain S1 past a refused release"
    );
}

/// The return gate at staging: the same orphaned use with a pending
/// return refuses the release (its return could still change state),
/// so the step fails with `Admission` exactly like the lifecycle
/// function above. The OK twin releases.
#[test]
fn joint_quarantine_end_orphaned_predecessor_refuses_pending_return() {
    use QuarantineEndPose::Doom;
    use pkcs11_types::CkRv;
    let (mut fixture, mut ingested2, _) = quarantine_end_claimed_shaped(
        Doom,
        &[
            ("C_SignInit", Some(CkRv::PENDING.0)),
            ("C_GenerateKey", None),
        ],
    );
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
    assert_eq!(
        claims,
        [0, 1],
        "the pending use still binds the dead predecessor"
    );
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    assert_eq!(
        coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2),
        Err(RawQuantumRefusal::Admission),
        "the pending return refuses the release"
    );
}

/// Seal the orphan scene's successor directly: stage the pruned batch
/// when `release` (the site releases the orphaned original), then seal
/// under a scripted successor birth. Returns whether the seal completed
/// and its outcome text. The unreleased arm skips staging, so the seal
/// meets the retained unclaimed original.
fn orphan_seal_outcome(release: bool) -> (bool, String) {
    use crate::semantics_objects::journal::{
        BirthKind, BootstrapReceipt, SessionBirthGrant, SessionClosureGrant,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(proof.incarnation_for_test(), 0);
    let attached = audit_handoff::attachment(&mut fixture);
    let generation = attached.generation();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    // Seal the first quantum under its own birth, so the successor seal
    // later meets only the second quantum's entries.
    seal_under(
        &mut fixture,
        &BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, generation),
        generation,
    )
    .expect("the first quantum seals");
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
    fixture.push(pid, 0, "C_SignInit", 2);
    fixture.push_object(pid, 0, "C_GenerateKey", 3);
    let raw2 = fixture.prepare(2);
    let (ingested2, _) = fixture.ingest(raw2);
    let coordinator = &mut fixture.real.scene.coordinator;
    while coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .unwrap()
        .is_some()
    {}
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
    assert_eq!(claims, [0, 1], "the use binds the dead predecessor");
    let successor = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .nth(1)
        .and_then(|(_, claim)| claim.as_ref().ok().cloned())
        .expect("the proof claimed the successor");
    fixture
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    if release {
        let mut ingested2 = ingested2;
        loop {
            let step = fixture
                .real
                .scene
                .coordinator
                .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2);
            if step != Ok(true) {
                assert_eq!(step, Ok(false), "staging succeeds: {step:?}");
                break;
            }
        }
    }
    let coordinator = &mut fixture.real.scene.coordinator;
    let fence = coordinator
        .joint_capture()
        .adapter()
        .voided_through_for_test();
    let grant =
        SessionBirthGrant::scripted(successor, BirthKind::AbsenceAppearance, fence, generation);
    let fresh = BootstrapReceipt::attest(coordinator.joint_capture().adapter(), &grant)
        .expect("the successor birth attests");
    match seal_under(&mut fixture, &fresh, generation) {
        Ok(success) => (true, format!("{success:?}")),
        Err(failure) => (false, format!("{:?}", failure.gap)),
    }
}

/// One direct seal under `bootstrap` on this scene's adapter: a clean
/// audit at the consumed frontier with the receipt's own birth
/// evidence. Both quantum seals of [`orphan_seal_outcome`] run here.
fn seal_under(
    fixture: &mut JointScene,
    bootstrap: &crate::semantics_objects::journal::BootstrapReceipt,
    generation: u64,
) -> Result<
    crate::semantics_objects::journal::SealSuccess,
    crate::semantics_objects::journal::SealFailure,
> {
    use crate::semantics_objects::journal::{
        H3DispositionEvidence, JournalAuditReceipt, ScriptedBirthSource, SessionBirthEvidence,
    };
    struct SteadyFaultCell(u64);
    impl crate::semantics_objects::journal::FaultEpoch for SteadyFaultCell {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(self.0)
        }
    }
    let coordinator = &mut fixture.real.scene.coordinator;
    let audit = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(u64::MAX),
        generation,
    );
    let frontier = coordinator.joint_capture().adapter().consumed_frontier();
    let evidence = SessionBirthEvidence::scripted_for_receipt(bootstrap);
    let mut births = ScriptedBirthSource::once(evidence);
    let (adapter, model) = coordinator.joint_capture_mut().parts();
    adapter.seal(
        model,
        &audit,
        bootstrap,
        frontier,
        &mut births,
        &SteadyFaultCell(8),
    )
}

/// Delayed-END orphan setup: like `orphan_seal_outcome` through the
/// prune, but the pre-proof use's END is late (dropped after claiming,
/// simulating algorithm-level late delivery): BEGIN retained, dead
/// claim pruned, ordinary return admitted, END delayed. Returns the
/// fixture, the second ingest, the successor proof and the closure
/// generation; the caller stages (or not) and seals.
fn delayed_end_orphan_setup() -> (
    JointScene,
    crate::semantics_objects::journal::joint_driver::IngestedRaw,
    crate::semantics_objects::journal::JournalDomainProof,
    u64,
) {
    use crate::semantics_objects::journal::{BirthKind, BootstrapReceipt, SessionClosureGrant};
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(proof.incarnation_for_test(), 0);
    let attached = audit_handoff::attachment(&mut fixture);
    let generation = attached.generation();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    seal_under(
        &mut fixture,
        &BootstrapReceipt::scripted(proof, BirthKind::ExecMarker, 0, generation),
        generation,
    )
    .expect("the first quantum seals");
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
    fixture.push(pid, 0, "C_SignInit", 2);
    fixture.push_object(pid, 0, "C_GenerateKey", 3);
    let raw2 = fixture.prepare(2);
    let (ingested2, _) = fixture.ingest(raw2);
    let coordinator = &mut fixture.real.scene.coordinator;
    while coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .unwrap()
        .is_some()
    {}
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
    assert_eq!(claims, [0, 1], "the use binds the dead predecessor");
    let successor = coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .nth(1)
        .and_then(|(_, claim)| claim.as_ref().ok().cloned())
        .expect("the proof claimed the successor");
    fixture
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    // Late delivery: the use's END has not arrived yet. Everything
    // else (BEGIN, admitted return, pruned dead claim) stands.
    let invocation = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .joint_resource_origin()
        .expect("the use names its original")
        .invocation();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_drop_staged_end_for_test(invocation),
        "the use's staged END drops for late delivery"
    );
    (fixture, ingested2, successor, generation)
}

/// Delayed-END twin of the orphan release: BEGIN retained, dead claim
/// pruned, ordinary return admitted, END delayed. Retirement still
/// reports Orphaned (never NothingRetained), staging releases under
/// the orphan gap, and the successor seal completes instead of
/// stranding on the unclaimed open entry.
#[test]
fn joint_quarantine_end_delayed_end_orphan_releases_and_seals() {
    use crate::semantics_objects::journal::{
        BirthKind, BootstrapReceipt, PredecessorRetireOutcome, SessionBirthGrant,
    };
    let (mut fixture, mut ingested2, successor, generation) = delayed_end_orphan_setup();
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let batch = coordinator.prepared_semantic_batch().unwrap();
        let admitted = batch.admission_at(0).expect("the use stages first").clone();
        let proof = batch
            .claims()
            .next()
            .and_then(|(_, claim)| claim.as_ref().ok().cloned())
            .expect("the use claimed");
        assert_eq!(
            coordinator
                .joint_capture_mut()
                .adapter_mut()
                .retire_predecessor_original(&admitted, &proof),
            PredecessorRetireOutcome::Orphaned,
            "a delayed-END original is still retained"
        );
    }
    loop {
        let step = fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2);
        if step != Ok(true) {
            assert_eq!(step, Ok(false), "staging succeeds: {step:?}");
            break;
        }
    }
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    let orphans = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let staged_gaps = coordinator.registry().staged_gaps_for_test();
        coordinator
            .registry()
            .gaps()
            .iter()
            .chain(staged_gaps.iter())
            .filter(|gap| gap.reason == "joint_predecessor_orphan_claim_history_loss")
            .count()
    };
    assert_eq!(orphans, 1, "the delayed use counts exactly its orphan gap");
    let fence = fixture
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .voided_through_for_test();
    let grant =
        SessionBirthGrant::scripted(successor, BirthKind::AbsenceAppearance, fence, generation);
    let fresh = BootstrapReceipt::attest(
        fixture.real.scene.coordinator.joint_capture().adapter(),
        &grant,
    )
    .expect("the successor birth attests");
    let (completed, outcome) = match seal_under(&mut fixture, &fresh, generation) {
        Ok(success) => (true, format!("{success:?}")),
        Err(failure) => (false, format!("{:?}", failure.gap)),
    };
    assert!(
        completed,
        "the seal completes past the delayed release: {outcome}"
    );
}

/// The orphan release consumes the proved return through the shared
/// fence: after staging releases the pruned use's original, its
/// physical namespace is fenced at least at the released return, and
/// re-attesting the use refuses stale instead of rebinding. (The
/// replay-across-exec direction of the same fence is pinned by the C2
/// invariant test; this pins the release-to-floor direction.)
#[test]
fn joint_quarantine_end_orphan_release_advances_physical_floor() {
    use crate::semantics_objects::journal::AttestationRefusal;
    use QuarantineEndPose::Doom;
    let (mut fixture, mut ingested2, _) =
        quarantine_end_claimed(Doom, &["C_SignInit", "C_GenerateKey"]);
    fixture
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    let before: Vec<u64> = fixture
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .physical_return_floors_for_test()
        .values()
        .copied()
        .collect();
    assert!(
        before.iter().all(|floor| *floor == 0),
        "no seal ran, so no return was consumed yet: {before:?}"
    );
    let admitted = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .clone();
    let return_ns = admitted
        .journal_return_ns()
        .expect("the pruned use admitted its return");
    loop {
        let step = fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2);
        if step != Ok(true) {
            assert_eq!(step, Ok(false), "staging succeeds: {step:?}");
            break;
        }
    }
    let after: Vec<u64> = fixture
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .physical_return_floors_for_test()
        .values()
        .copied()
        .collect();
    assert!(
        after.iter().any(|floor| *floor >= return_ns),
        "the release fences at least the released return ({return_ns}): {after:?}"
    );
    assert!(
        after.iter().max() > before.iter().max(),
        "staging advanced the fence: {before:?} -> {after:?}"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .attest_key(&admitted),
        Err(AttestationRefusal::InvocationStale),
        "the fenced namespace refuses the released use's re-attestation"
    );
}

/// Fail-closed twin: without a reserved return-fence namespace the
/// orphan release refuses and leaves the entry retained, instead of
/// consuming a return it cannot fence.
#[test]
fn joint_quarantine_end_orphan_release_refuses_without_fence_namespace() {
    use QuarantineEndPose::Doom;
    let (mut fixture, mut ingested2, _) =
        quarantine_end_claimed(Doom, &["C_SignInit", "C_GenerateKey"]);
    fixture
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .prune_dead_claims_for_test();
    let admitted = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .clone();
    let invocation = admitted
        .joint_resource_origin()
        .expect("the use names its original")
        .invocation();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .drop_open_return_floor_for_test(invocation),
        "precondition: the use's fence namespace drops"
    );
    let mut staged = false;
    loop {
        let step = fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, &mut ingested2);
        if step != Ok(true) {
            assert_eq!(
                step,
                Err(crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::Admission),
                "the unreleasable orphan refuses the step: {step:?}"
            );
            break;
        }
        staged = true;
    }
    assert!(
        !staged,
        "the use stages first, so its refusal is the first step"
    );
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .retained_starts_for_test()
            .iter()
            .any(|(thread, sequence, _)| (*thread, *sequence) == invocation),
        "the refused release retains the original"
    );
}

/// The released orphan never stalls the successor's seal: after staging
/// releases the pruned use's original, a direct seal under the
/// successor's birth completes. Without staging, the retained unclaimed
/// original blocks the same seal.
#[test]
fn joint_quarantine_end_released_orphan_seal_completes() {
    let (completed, outcome) = orphan_seal_outcome(true);
    assert!(completed, "the seal completes past the release: {outcome}");
    let (completed, outcome) = orphan_seal_outcome(false);
    assert_eq!(
        (completed, outcome.as_str()),
        (false, "BoundNotReady"),
        "the retained unclaimed original holds the seal bound"
    );
}
