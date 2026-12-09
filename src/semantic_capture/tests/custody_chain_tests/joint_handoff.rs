//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Actual collected H0, current validation and original prepared admissions.
//! No object bootstrap or ordinary Joint activation is supplied by this seam.

use super::*;
use crate::attach::SessionDrainProducers;
use crate::events::{EventDrain, EventsDomain, ScriptedRecords, record_bytes};
use crate::semantics_objects::journal::joint_driver::{
    IngestedRaw, RawJointQuantum, RawQuantumRefusal,
};
use crate::semantics_objects::journal::tests::{
    ENTRY_NS, KeepupRng, begin_bytes_shaped, end_bytes, end_bytes_absent, end_bytes_getattr,
    function_id,
};
use crate::semantics_objects::journal::{
    AttestationRefusal, H3DispositionEvidence, JournalDomainProof, SessionDrainGrant,
};
use p11scope_ebpf_common::object_journal::{JournalRecord, decode_journal_record};
use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_ACCESS, publish_object_descriptors};

#[path = "joint_audit_handoff.rs"]
mod audit_handoff;
#[path = "joint_audit_fanout.rs"]
mod fanout;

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
            .prepare_joint_births(
                $ingested,
                &$fixture.producers,
                &mut births,
                |candidate, absence, input, binding, proof, adapter| {
                    // A READY marker row: the re-minted observation
                    // births through the exec-marker arm.
                    let (row, control, _) =
                        publisher.publish_stamped(&["0", "1"], $attached.generation());
                    let mut rows = NativeBirthRows { row, control };
                    let mut owned = h0.0.borrow_mut();
                    let super::HeldH0 { capture, io, .. } = &mut *owned;
                    capture.validate_birth_candidate(io, &candidate, false)?;
                    let witness = capture.finish_birth(
                        candidate, absence, input, binding, $attached, proof, adapter, &mut rows,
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

/// v080 joint-wedge (a): predecessor-first deferrals on a protected
/// feed terminate: three consecutive declines evict the row like a
/// stranded one (structurally safe), the observation re-mints, and
/// the fresh birth installs — instead of declining forever with
/// zero installs (B1 soak: predecessor_first x72, predecessor_claim
/// x1397, no install ever). RED before the fix: nothing installs by
/// batch 6 and declines never evict. Twin (green): the quarantine
/// deferred-birth cell above (unprotected evict-and-install) and the
/// stranded-decline cells (exhausted rows decline without evicting).
#[test]
fn joint_wedge_predecessor_declines_evict_then_install() {
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    // q1: the fresh sighting births and installs; commit and publish
    // register the row (protected from here on).
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    let first_offer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .birth_for_test()
        .expect("the fresh sighting offers a birth");
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    assert!(
        births1.reoffers.is_empty(),
        "nothing to re-offer after an install"
    );
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    // Contract pin: a receipt selects Joint already, never stranded.
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .registry()
            .joint_image_router_birth_stranded(
                image,
                &fixture
                    .real
                    .h0
                    .0
                    .borrow()
                    .capture
                    .current_routers_for(image, 0)
            ),
        "an installed row is never stranded"
    );
    // Doom the installed key: every later batch defers predecessor-first.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof0),
        "the tracked key dooms"
    );
    // q2..q4: use-first order defers predecessor-first and declines;
    // the third consecutive decline evicts. Re-doom the latest mint
    // after each batch so every batch defers deterministically.
    let mut sequence = 2u64;
    for batch in 2..=4u64 {
        fixture.push(pid, 0, "C_SignInit", sequence);
        fixture.push_object(pid, 0, "C_GenerateKey", sequence + 1);
        sequence += 2;
        let raw = fixture.prepare(2);
        let (mut ingested, _) = fixture.ingest(raw);
        claim_all(&mut fixture, &ingested);
        let lower = batch as u32 - 2;
        assert_eq!(
            claim_incarnations(&fixture),
            [lower, lower + 1],
            "batch {batch}: the use binds dead, the proof mints"
        );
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
            .inject_current_birth_for_test(0, (first_offer.0, first_offer.1.clone(), quantum));
        let (births, installed) = prepare_births!(fixture, &ingested, &attached);
        assert_eq!(
            births.installed, 0,
            "batch {batch}: the deferral installs nothing"
        );
        assert!(installed.is_empty(), "batch {batch}: nothing installed");
        assert_eq!(
            births.reoffers.len(),
            1,
            "batch {batch}: the deferral re-offers"
        );
        let mut reoffers = births.reoffers;
        let reoffer = reoffers.pop().expect("batch re-offered");
        assert_eq!(reoffer.caller, Some(caller));
        assert_eq!(reoffer.image, image);
        assert_eq!(reoffer.file, 0);
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        if batch < 4 {
            assert!(!evicted, "batch {batch}: protected rows decline");
        } else {
            assert!(evicted, "batch {batch}: the third decline evicts");
        }
        stage_all(&mut fixture, &mut ingested);
        // Re-doom the batch's mint (after staging, like production
        // doom landing between batches) so the next batch defers too.
        // No re-doom after the last deferring batch: q5 must install.
        if batch < 4 {
            let latest = latest_claim_proof(&fixture);
            assert!(
                fixture
                    .real
                    .scene
                    .coordinator
                    .joint_capture_mut()
                    .adapter_mut()
                    .pose_capable_doom_for_test(latest),
                "batch {batch}: the mint re-dooms"
            );
        }
        finish_and_commit(&mut fixture);
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        2,
        "two declines, then the capped third evicts"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        1,
        "the evicting re-offer arms"
    );
    // q5: the eviction arms a one-observation cooldown; consuming it
    // stands in for the cooldown-sinking re-observation, so the next
    // scan re-mints and its birth installs.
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
    fixture.push(pid, 0, "C_SignInit", sequence);
    sequence += 1;
    let raw5 = fixture.prepare(1);
    let (mut ingested5, _) = fixture.ingest(raw5);
    claim_all(&mut fixture, &ingested5);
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
        "the re-minted birth rides q5's receipt"
    );
    let (births5, installed5) = prepare_births!(fixture, &ingested5, &attached);
    assert_eq!(births5.installed, 1, "the re-minted birth installs");
    assert!(
        births5.reoffers.is_empty(),
        "nothing left to re-offer: {:?}",
        births5.reoffers.len()
    );
    assert_eq!(
        installed5.as_slice(),
        [(image, 0)],
        "the install lands where the re-offer pointed"
    );
    let proof5 = latest_claim_proof(&fixture);
    stage_all(&mut fixture, &mut ingested5);
    finish_and_commit(&mut fixture);
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1, "exactly the fresh feed is Joint");
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 2, "fresh Joint row plus retired S1 row");
    assert!(
        edges.iter().any(|edge| edge.api_returns.unwrap_or(0) > 0),
        "the retired row keeps its S1 count: {edges:?}"
    );
    // The install cleared the streak: a second episode gets a fresh
    // bounded grace (two declines, then evict) instead of evicting
    // immediately. Re-doom q5's live key first.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof5),
        "q5's key re-dooms"
    );
    for batch in 6..=8u64 {
        fixture.push(pid, 0, "C_SignInit", sequence);
        fixture.push_object(pid, 0, "C_GenerateKey", sequence + 1);
        sequence += 2;
        let raw = fixture.prepare(2);
        let (mut ingested, _) = fixture.ingest(raw);
        claim_all(&mut fixture, &ingested);
        // The re-minted router binds a fresh binding: incarnations
        // restart at zero for the second episode.
        let lower = batch as u32 - 6;
        assert_eq!(
            claim_incarnations(&fixture),
            [lower, lower + 1],
            "batch {batch}: the use binds dead, the proof mints"
        );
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
            .inject_current_birth_for_test(0, (first_offer.0, first_offer.1.clone(), quantum));
        let (births, installed) = prepare_births!(fixture, &ingested, &attached);
        assert_eq!(
            births.installed, 0,
            "batch {batch}: the deferral installs nothing"
        );
        assert!(installed.is_empty(), "batch {batch}: nothing installed");
        assert_eq!(
            births.reoffers.len(),
            1,
            "batch {batch}: the deferral re-offers"
        );
        let mut reoffers = births.reoffers;
        let reoffer = reoffers.pop().expect("batch re-offered");
        assert_eq!(reoffer.caller, Some(caller));
        assert_eq!(reoffer.image, image);
        assert_eq!(reoffer.file, 0);
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        if batch < 8 {
            assert!(!evicted, "batch {batch}: the fresh streak declines first");
        } else {
            assert!(evicted, "batch {batch}: the capped streak evicts again");
        }
        stage_all(&mut fixture, &mut ingested);
        if batch < 8 {
            let latest = latest_claim_proof(&fixture);
            assert!(
                fixture
                    .real
                    .scene
                    .coordinator
                    .joint_capture_mut()
                    .adapter_mut()
                    .pose_capable_doom_for_test(latest),
                "batch {batch}: the mint re-dooms"
            );
        }
        finish_and_commit(&mut fixture);
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        4,
        "two declines per episode across two episodes"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        2,
        "one evicting re-offer per episode"
    );
}

/// r17 s4: the wedge survives its evict (stale proof or persistent
/// pressure refuses the re-mint too). Attempts past the cap land
/// final with a FRESH typed row (never coalesced) while still
/// reminting (stopping would block the M1 transfer). Drives
/// `execute_birth_reoffer` directly on q1's installed row:
/// decline, decline, evict, remint+row.
#[test]
fn joint_wedge_surviving_evict_lands_final_ttl_exhausted() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
    };
    let mut outcomes = Vec::new();
    for _ in 0..4 {
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        outcomes.push(evicted);
    }
    assert_eq!(
        outcomes,
        [false, false, true, false],
        "decline, decline, evict, then row (nothing left to remint: converges)"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        2,
        "two declines"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        1,
        "the evicting re-offer arms"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_ttl_exhausted,
        1,
        "the surviving wedge lands final exactly once"
    );
    fixture.real.scene.coordinator.registry_mut().publish();
    let ttl_rows: Vec<_> = fixture
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.reason.contains("ttl_exhausted"))
        .collect();
    assert_eq!(ttl_rows.len(), 1, "one fresh final row: {ttl_rows:?}");
    assert!(
        ttl_rows[0].reason.contains("predecessor_first"),
        "the row keeps its original cause: {}",
        ttl_rows[0].reason
    );
    assert_eq!(ttl_rows[0].caller, Some(caller));
}

/// Fix2 (devin F4/spark F4): the re-offer streak is u32, so a
/// forever wedge rows fresh ttl_exhausted strikes past 255 instead
/// of saturating and coalescing. 260 direct capped re-offers land
/// 257 distinct rows (strikes 4..=260).
#[test]
fn joint_wedge_ttl_strikes_stay_fresh_past_255() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    use std::collections::BTreeSet;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_deferred_resource_capacity".to_string(),
        transient_pressure: true,
    };
    for _ in 0..260 {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        let _ = coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer);
    }
    fixture.real.scene.coordinator.registry_mut().publish();
    let strikes: BTreeSet<u32> = fixture
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.reason.contains("ttl_exhausted"))
        .map(|gap| {
            gap.reason
                .rsplit("strikes=")
                .next()
                .expect("strikes ordinal")
                .parse::<u32>()
                .expect("numeric strikes")
        })
        .collect();
    assert_eq!(strikes.len(), 257, "every row fresh, none coalesced");
    assert_eq!(*strikes.iter().max().expect("rows"), 260, "past 255");
    assert_eq!(*strikes.iter().next().expect("rows"), 4, "from the cap");
}

/// r2-s1: the ttl-exhausted disclosure mints a uses-quorum successor
/// when the binding is successorless (genesis dead, no live), so the
/// next pass binds live and attribution resumes — with a recovery
/// row. q1 installs, the key dooms (dead + voided); the direct
/// disclosure call mints and rows both records.
#[test]
fn joint_wedge_ttl_final_mints_quorum_successor() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof0),
        "the tracked key dooms (dead + voided)"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
    };
    let routers = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .current_routers_for(image, 0);
    assert!(!routers.is_empty(), "the observation persists");
    fixture
        .real
        .scene
        .coordinator
        .disclose_birth_reoffer_ttl_exhausted(&reoffer, 4, &routers);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_ttl_exhausted,
        1,
        "one ttl row"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.reason.contains("ttl_exhausted")),
        "ttl row present"
    );
    assert!(
        gaps.iter()
            .any(|gap| gap.reason.contains("joint_reentry_completed")
                && gap.reason.contains("uses_quorum pass=")),
        "quorum recovery row present with ordinal: {:?}",
        gaps.iter().map(|gap| &gap.reason).collect::<Vec<_>>()
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        1,
        "one quorum mint fired"
    );
}

/// Fix2 twin (devin F1): a healthy live key under capacity pressure
/// survives — four capacity-caused capped re-offers row their typed
/// ttl rows but mint nothing, retire nothing, and the key keeps
/// converting on the next batch.
#[test]
fn joint_wedge_capacity_pressure_never_mints() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_deferred_resource_capacity".to_string(),
        transient_pressure: true,
    };
    let routers = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .current_routers_for(image, 0);
    assert!(!routers.is_empty(), "the observation persists");
    for strikes in 4..8u32 {
        fixture
            .real
            .scene
            .coordinator
            .disclose_birth_reoffer_ttl_exhausted(&reoffer, strikes, &routers);
    }
    fixture.real.scene.coordinator.registry_mut().publish();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        0,
        "pressure never mints"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap.reason.contains("ttl_exhausted"))
            .count(),
        4,
        "four fresh pressure rows"
    );
    assert!(
        gaps.iter().all(|gap| !gap.reason.contains("uses_quorum")),
        "no quorum row of any kind"
    );
    // The key converts on: q2's call binds the same live genesis
    // (incarnation 0 — no successor minted, nothing retired) and
    // stages cleanly.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    assert_eq!(
        claim_incarnations(&fixture),
        [0],
        "q2 binds the surviving genesis"
    );
    let _ = prepare_births!(fixture, &ingested2, &attached);
    stage_all(&mut fixture, &mut ingested2);
    finish_and_commit(&mut fixture);
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        0,
        "still no mint after q2"
    );
}

/// Fix2 twin (devin F1): a fenced-doomed live key's orphaned call is
/// counted — the stuck-proof disclosure mints past it and the
/// recovery row names the retirement and its orphaned claim.
#[test]
fn joint_wedge_quorum_mint_counts_orphans() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    // q2 files its claim but never converts (stays unconverted).
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_fenced_doom_for_test(&proof0),
        "the live key fence-doomed (fallback mark, still live)"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
    };
    let routers = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .current_routers_for(image, 0);
    assert!(!routers.is_empty(), "the observation persists");
    fixture
        .real
        .scene
        .coordinator
        .disclose_birth_reoffer_ttl_exhausted(&reoffer, 4, &routers);
    fixture.real.scene.coordinator.registry_mut().publish();
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    let quorum_rows: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.contains("uses_quorum pass="))
        .collect();
    assert_eq!(quorum_rows.len(), 1, "one recovery row: {gaps:?}");
    assert!(
        quorum_rows[0].reason.contains("retired=1"),
        "the row names the retirement: {}",
        quorum_rows[0].reason
    );
    // Both unconverted claims count: q1's call installed its birth
    // but never converted either, so q1's and q2's claims orphan
    // together.
    assert!(
        quorum_rows[0].reason.contains("orphaned=2"),
        "the row counts the orphaned calls: {}",
        quorum_rows[0].reason
    );
}

/// Fix2 twin (devin F1): capacity pressure never mints even past a
/// doomed key — the mint waits for a stuck-proof re-offer, never a
/// pressure one. The doomed key keeps its live flag (no retirement)
/// and no quorum row fires.
#[test]
fn joint_wedge_pressure_never_mints_past_doomed() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_fenced_doom_for_test(&proof0),
        "the live key fence-doomed"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_registration_Capacity".to_string(),
        transient_pressure: true,
    };
    let routers = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .current_routers_for(image, 0);
    assert!(!routers.is_empty(), "the observation persists");
    fixture
        .real
        .scene
        .coordinator
        .disclose_birth_reoffer_ttl_exhausted(&reoffer, 4, &routers);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        0,
        "pressure never mints, even past doom"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.reason.contains("ttl_exhausted")),
        "the pressure episode still rows"
    );
    assert!(
        gaps.iter().all(|gap| !gap.reason.contains("uses_quorum")),
        "no quorum row of any kind"
    );
}

/// A stranded eviction recovers on the next batch: q1 registers the
/// key and reduces a real S1 call before any birth installs (the
/// touched never-Joint row); q2's birth refuses per-key
/// `Registration(Capacity)` and defers with a re-offer; executing
/// that re-offer evicts the stranded row; q3 re-mints a fresh key
/// whose birth installs Joint, while the old row retires with its
/// S1 count intact. The q2 offer is posed (a real offer's capture
/// and cut, re-quantumed: the binding ended its retry with real
/// routed calls); the void doom stands in for the red leg's early
/// joint voids, which fence the pre-cut affecting history so the
/// re-minted birth installs through the novelty-broken reseed
/// fallback (unfenced pre-cut history would refuse, exactly as the
/// shed-then-bind rule requires). Every path under test is shipped
/// code.
#[test]
fn joint_stranded_reoffer_recovery_installs_fresh_birth() {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    use crate::semantics_key_use::FeedMode;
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
    // q1 establishes and REGISTERS the key with a real S1 call; the
    // birth stays undecided, so the row is touched never-Joint.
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
    // Publish (not commit): the staged registration and S1 call apply,
    // so the row is registered and really touched, while capture and
    // adapter state stay exactly as the quarantine twin leaves them.
    fixture.real.scene.coordinator.registry_mut().publish();
    {
        let registry = fixture.real.scene.coordinator.registry();
        assert_eq!(
            registry.joint_feeds(),
            0,
            "q1 installs no birth: the row stays S1Only"
        );
        let edges: Vec<_> = registry.instance_semantic_edges().collect();
        assert_eq!(edges.len(), 1, "q1 registers one row");
        assert_eq!(
            edges[0].api_returns,
            Some(1),
            "q1's real S1 call touches the row"
        );
    }
    // q2: the use runs on the registered touched row, so the posed
    // offer refuses per-key capacity and defers with a re-offer.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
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
    assert_eq!(births2.installed, 0, "the capacity-refused birth defers");
    assert!(installed2.is_empty(), "nothing installed while deferred");
    assert_eq!(births2.reoffers.len(), 1, "the deferral re-offers");
    let reoffer = &births2.reoffers[0];
    assert_eq!(reoffer.caller, Some(caller));
    assert_eq!(reoffer.image, image);
    assert_eq!(reoffer.file, 0);
    assert_eq!(
        gap_count(&fixture, "joint_birth_deferred_registration_Capacity"),
        1,
        "the deferral names registration capacity"
    );
    stage_all(&mut fixture, &mut ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    // A void dooms q1's tracked key after q2's deferral decided, so
    // the Capacity deferral stands and the void fences the pre-cut
    // affecting history q3's re-minted birth is novelty-broken
    // against — the red leg's early joint voids, which let the
    // re-minted birth install through the reseed fallback.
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
    // Execute q2's re-offer: the stranded row evicts and re-arms the
    // observation, so q3 re-mints the birth.
    let mut reoffers = births2.reoffers;
    let reoffer = reoffers.pop().expect("q2 re-offered");
    let evicted = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
    };
    assert!(evicted, "the stranded re-offer evicts and re-arms");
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
    // q3: the evicted observation re-mints, so this call binds a fresh
    // key whose birth installs.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.prepare(1);
    let (mut ingested3, _) = fixture.ingest(raw3);
    claim_all(&mut fixture, &ingested3);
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
    // Recovery census: two rows — the fresh Joint install and the
    // retired old row with its S1 count intact.
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1, "exactly the fresh feed is Joint");
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 2, "old and fresh rows are both retained");
    let (fresh, old): (Vec<_>, Vec<_>) = edges
        .into_iter()
        .partition(|edge| edge.feed.mode() == FeedMode::Joint);
    assert_eq!(fresh.len(), 1, "one fresh Joint row");
    assert!(
        fresh[0].feed.selected_receipt().is_some(),
        "the fresh row carries the installed receipt"
    );
    assert_eq!(old.len(), 1, "one retired old row");
    assert_eq!(
        old[0].api_returns,
        Some(2),
        "the old row keeps q1's and q2's S1 counts"
    );
    assert_eq!(
        registry.instance_lifecycle_for_test(old[0].id),
        Some(InstanceLifecycle::Retired),
        "the evicted old row retired"
    );
}

/// A stranded row under caller-posed global exhaustion declines its
/// re-offer and keeps counting: q1 registers the row with a real S1
/// call; the pose exhausts (negative or identity table); q2's birth
/// refuses per-key capacity and defers with a re-offer that must
/// decline without evicting; q3's routed call still reduces on the
/// live old row. `pose` runs after q2's deferral decides (so the
/// deferral mechanics match the recovery twin) and before the
/// re-offer executes; `lived` is the old row's expected live
/// lifecycle afterwards (exhaustion invalidates, never retires).
fn stranded_decline_keeps_counting(
    pose: impl FnOnce(&mut JointScene),
    lived: crate::discovery::caller_registry::instance_input::InstanceLifecycle,
) {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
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
    // q1 establishes and registers the key with a real S1 call; the
    // birth stays undecided, so the row is touched never-Joint.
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
    fixture.real.scene.coordinator.registry_mut().publish();
    {
        let registry = fixture.real.scene.coordinator.registry();
        assert_eq!(
            registry.joint_feeds(),
            0,
            "q1 installs no birth: the row stays S1Only"
        );
        let edges: Vec<_> = registry.instance_semantic_edges().collect();
        assert_eq!(edges.len(), 1, "q1 registers one row");
        assert_eq!(
            edges[0].api_returns,
            Some(1),
            "q1's real S1 call touches the row"
        );
    }
    // q2: the use runs on the registered touched row, so the posed
    // offer refuses per-key capacity and defers with a re-offer.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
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
    assert_eq!(births2.installed, 0, "the capacity-refused birth defers");
    assert!(installed2.is_empty(), "nothing installed while deferred");
    assert_eq!(births2.reoffers.len(), 1, "the deferral re-offers");
    let reoffer = &births2.reoffers[0];
    assert_eq!(reoffer.caller, Some(caller));
    assert_eq!(reoffer.image, image);
    assert_eq!(reoffer.file, 0);
    assert_eq!(
        gap_count(&fixture, "joint_birth_deferred_registration_Capacity"),
        1,
        "the deferral names registration capacity"
    );
    // Exhaust globally before the re-offer executes: no fresh
    // registration could be accepted now.
    pose(&mut fixture);
    stage_all(&mut fixture, &mut ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    // Execute q2's re-offer: exhaustion declines it without
    // evicting, so the observation stays for later calls.
    let domain = fixture.real.lane.domain();
    let before = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(
        before.len(),
        1,
        "the observation is live before the re-offer"
    );
    let mut reoffers = births2.reoffers;
    let reoffer = reoffers.pop().expect("q2 re-offered");
    // Contract pin: exhaustion names a hopeless row, never stranded.
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .registry()
            .joint_image_router_birth_stranded(
                image,
                &fixture
                    .real
                    .h0
                    .0
                    .borrow()
                    .capture
                    .current_routers_for(image, 0)
            ),
        "an exhausted row is never stranded"
    );
    let evicted = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
    };
    assert!(!evicted, "an exhausted registry declines without evicting");
    let after = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        1,
        "the declined re-offer counts as declined"
    );
    // q3: a routed call on the kept observation still reduces on the
    // live old row — exhaustion marks it historical-only, never
    // dropped.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.prepare(1);
    let (mut ingested3, _) = fixture.ingest(raw3);
    claim_all(&mut fixture, &ingested3);
    let (births3, _) = prepare_births!(fixture, &ingested3, &attached);
    assert_eq!(births3.installed, 0, "no birth installs on the kept row");
    stage_all(&mut fixture, &mut ingested3);
    finish_and_commit(&mut fixture);
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        0,
        "no birth ever installed: the row stays S1Only"
    );
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 1, "no eviction minted a replacement row");
    assert_eq!(
        edges[0].api_returns,
        Some(3),
        "q1's, q2's and q3's routed calls all count on the kept row"
    );
    assert_eq!(
        edges[0].historical_only_returns, 2,
        "the two calls reduced under exhaustion count historical-only"
    );
    assert_eq!(
        registry.instance_lifecycle_for_test(edges[0].id),
        Some(lived),
        "the kept row stays live, never retired"
    );
    assert!(
        lived != InstanceLifecycle::Retired,
        "the helper only models live outcomes"
    );
    let kept = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(kept, before, "the observation is still live after q3");
}

/// Negative-exhaustion twin: the negative table fills through the
/// real loss-retention path, the next loss refuses and latches
/// global exhaustion, and the stranded re-offer declines — the old
/// observation keeps counting instead of evicting into a
/// registration that could never be accepted.
#[test]
fn joint_reoffer_declines_negative_exhausted_row_keeps_counting() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, InstanceReason, Scope, loss, position,
    };
    use p11scope_ebpf_common::ImageIdentity;
    stranded_decline_keeps_counting(
        |fixture| {
            let domain = fixture.real.lane.domain();
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 0,
            };
            // No room for one more negative: the next retained loss
            // refuses through the production path, latching global
            // exhaustion and invalidating rows without retiring or
            // flagging any of them.
            let occupied = fixture
                .real
                .scene
                .coordinator
                .registry()
                .reference_negative_occupied();
            let coordinator = &mut fixture.real.scene.coordinator;
            coordinator
                .registry_mut()
                .reference_negative_limit(occupied);
            coordinator.registry_mut().note_instance_semantic_loss(loss(
                Scope::Image(domain, image),
                position(domain, 1),
                InstanceReason::SemanticLoss,
            ));
            coordinator.registry_mut().publish();
        },
        InstanceLifecycle::Uncertain,
    );
}

/// Identity-exhaustion twin: the global identity-exhausted flag is
/// set (the steady state a next-id overflow leaves; the overflow
/// itself is one registration per u32 id space and not drivable),
/// and the stranded re-offer declines — the old observation keeps
/// counting instead of evicting into a registration that could
/// never be accepted.
#[test]
fn joint_reoffer_declines_identity_exhausted_row_keeps_counting() {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    stranded_decline_keeps_counting(
        |fixture| {
            fixture
                .real
                .scene
                .coordinator
                .registry_mut()
                .pose_identity_exhausted_for_test();
        },
        InstanceLifecycle::Observed,
    );
}

/// Claim every prepared admission of one ingested quantum.
fn claim_all(fixture: &mut JointScene, ingested: &IngestedRaw) {
    while fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, ingested)
        .unwrap()
        .is_some()
    {}
}

/// Each prepared claim's incarnation in batch order.
fn claim_incarnations(fixture: &JointScene) -> Vec<u32> {
    fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(_, claim)| {
            claim
                .as_ref()
                .map_or(REFUSED_CLAIM, |proof| proof.incarnation_for_test())
        })
        .collect()
}

/// Stage every prepared admission through the S1-only disposition.
fn stage_all(fixture: &mut JointScene, ingested: &mut IngestedRaw) {
    loop {
        let step = fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, ingested);
        if step != Ok(true) {
            assert_eq!(step, Ok(false), "staging succeeds: {step:?}");
            break;
        }
    }
}

/// Finish the prepared batch and commit it, like one published pass.
fn finish_and_commit(fixture: &mut JointScene) {
    let coordinator = &mut fixture.real.scene.coordinator;
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    commit_only(fixture);
}

/// Commit the staged batch, like one published pass. The batch must
/// already be finished (taken).
fn commit_only(fixture: &mut JointScene) {
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
}

/// Count published plus staged gaps with one reason.
fn gap_count(fixture: &JointScene, reason: &str) -> usize {
    let registry = fixture.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| gap.reason == reason)
        .count()
}

/// The successor's birth follows stream order too: after the real
/// claim scan, a binding whose first claimed call in the batch is the
/// dead predecessor's (it ran before the batch's new object proof)
/// defers its birth. Live, binding that birth to the dead key, or
/// letting the later successor call govern it (the registry then drops
/// the grant: the key's first staged call is not its origin), left
/// every successor call unconverted until the running re-arm discarded
/// them. Returns, per claimed call in batch order, whether it would
/// defer the birth as its binding's first call.
fn quarantine_end_birth_deferrals(pose: QuarantineEndPose, order: &[&str]) -> Vec<bool> {
    let (fixture, _, _) = quarantine_end_claimed(pose, order);
    let coordinator = &fixture.real.scene.coordinator;
    coordinator
        .prepared_semantic_batch()
        .unwrap()
        .birth_deferrals_for_test(coordinator.joint_capture().adapter())
}

#[test]
fn joint_quarantine_end_birth_defers_on_a_predecessor_call() {
    use QuarantineEndPose::{Doom, Live};
    let cases: [(&str, QuarantineEndPose, &[&str], &[bool]); 5] = [
        (
            "use first",
            Doom,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[true, false, false],
        ),
        (
            "uses around the proof",
            Doom,
            &["C_SignInit", "C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[true, true, false, false],
        ),
        (
            "proof first",
            Doom,
            &["C_GenerateKey", "C_SignInit"],
            &[false, false],
        ),
        (
            "uses alone",
            Doom,
            &["C_SignInit", "C_SignInit"],
            &[false, false],
        ),
        (
            "live key",
            Live,
            &["C_SignInit", "C_GenerateKey"],
            &[false, false],
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(case, pose, order, want)| {
            let got = quarantine_end_birth_deferrals(*pose, order);
            (got != *want).then(|| format!("{case}: birth deferrals {got:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "birth deferrals: {wrong:#?}");
}

/// Quarantine-end keeps stream order through the real claim scan and
/// staging. After a capable doom, a use (`C_SignInit`) that executed
/// before the batch's new object proof (`C_GenerateKey`) claims the
/// dead predecessor (incarnation 0) and the proof and every later use
/// claim the one fresh successor: a later proof never back-dates an
/// earlier call. Every staging step then succeeds and no claim is left
/// on the dead predecessor: staging accounts each predecessor-claimed
/// call under its own claim as a counted plain-S1 gap, so neither the
/// successor's S1-only subject check (the live `Admission@0` staging
/// abandon) nor its seal (the live audit no-progress abandon) waits on
/// it. An image taint that lands mid-scan, after the batch's first
/// claim, refuses every later claim of the image (`ImageTainted`), so it
/// never mints behind an earlier claim, live key or doomed; staging
/// then reduces the claimed call whose original the taint removed as
/// plain S1 and stages every call instead of abandoning the quantum
/// (`Admission@0`). Negatives: steady uses alone never mint, and a live
/// key never mints.
#[test]
fn joint_quarantine_end_claims_follow_stream_order() {
    use QuarantineEndPose::{Doom, DoomThenTaintAfterFirstClaim, Live, TaintAfterFirstClaim};
    let all_staged = |staged: &[Result<bool, RawQuantumRefusal>], calls: usize| {
        staged.len() == calls + 1
            && staged[..calls].iter().all(|step| *step == Ok(true))
            && staged[calls] == Ok(false)
    };
    let mut wrong = Vec::new();
    let cases: [QuarantineEndCase; 7] = [
        (
            "use first",
            Doom,
            &["C_SignInit", "C_GenerateKey"],
            &[0, 1],
            (1, 1),
        ),
        (
            "uses around the proof",
            Doom,
            &["C_SignInit", "C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, 0, 1, 1],
            (1, 1),
        ),
        (
            "proof first",
            Doom,
            &["C_GenerateKey", "C_SignInit"],
            &[1, 1],
            (1, 1),
        ),
        (
            "uses alone",
            Doom,
            &["C_SignInit", "C_SignInit"],
            &[0, 0],
            (0, 0),
        ),
        (
            "live key",
            Live,
            &["C_SignInit", "C_GenerateKey"],
            &[0, 0],
            (0, 0),
        ),
        (
            "taint mid-scan",
            TaintAfterFirstClaim,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, REFUSED_CLAIM, REFUSED_CLAIM],
            (0, 0),
        ),
        (
            "doom, then taint mid-scan",
            DoomThenTaintAfterFirstClaim,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, REFUSED_CLAIM, REFUSED_CLAIM],
            (0, 0),
        ),
    ];
    for (case, pose, order, incarnations, counts) in cases {
        let (claims, staged, reentry, left) = quarantine_end_batch(pose, order);
        let minted = counts.0 > 0;
        if claims != incarnations
            || reentry != counts
            || !all_staged(&staged, order.len())
            || (minted && left != 0)
        {
            wrong.push(format!(
                "{case}: claims {claims:?} re-entry {reentry:?} staged {staged:?} \
                 predecessor claims left {left}"
            ));
        }
    }
    assert!(wrong.is_empty(), "quarantine-end batches: {wrong:#?}");
}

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

/// Retained twin: a mark through an older allocation agrees with the
/// audit. The first quantum's admission still owns its exact physical
/// H8 entry when the second quantum ingests, so the seam admits it as
/// retained, the disposition marks it exactly once, and the audit
/// check reports no disagreement.
#[test]
fn joint_retained_older_allocation_mark_agrees_with_audit() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    let (ingested1, _proof, grant) = fixture.ingest_with_grant(raw1);
    assert!(
        ingested1.matches_admission(&older),
        "the older admission is the first quantum's own"
    );
    // The second quantum ingests over the same grant without a second
    // prepared batch (the first is still pending): its identity is
    // newer, while the older entry stays open and unclaimed. The tick
    // delivers H0 into the raw; its batch is discarded, since staging
    // would backpressure on the still-pending first batch.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.collect_with_fault(&BirthFault);
    fixture.real.h0.0.borrow_mut().collected = Some(raw2);
    let _batch2 = fixture.real.tick();
    let raw2 = fixture
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .expect("the tick returns the collected raw");
    let ingested2 = raw2
        .ingest(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("the second quantum ingests: {reason:?}"));
    assert!(
        !ingested2.matches_admission(&older),
        "the older admission belongs to the first allocation"
    );
    assert!(
        ingested2.matches_retained_admission(
            &older,
            fixture.real.scene.coordinator.joint_capture().adapter()
        ),
        "the older admission still owns its exact H8 entry"
    );
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        ingested2
            .disposition_s1only_original(owner.adapter_mut(), &fixture.producers, &older)
            .expect("the retained admission marks")
            .consume_for(&older)
            .expect("the mark commits");
    }
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        let refusal = match ingested2.disposition_s1only_original(
            owner.adapter_mut(),
            &fixture.producers,
            &older,
        ) {
            Ok(_) => panic!("the retained entry is already marked"),
            Err(refusal) => refusal,
        };
        assert_eq!(
            refusal,
            RawQuantumRefusal::DispositionMismatch,
            "the retained entry is marked exactly once"
        );
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(ingested2.frontier()),
        None,
        "the retained mark agrees with the audit check"
    );
}

/// Label twin: the audit check names its disagreement. After two
/// quanta, a current-allocation mark agrees at the newer frontier;
/// at the older frontier the same state reports the end check, whose
/// ordinal the older frontier still bounds.
#[test]
fn joint_audit_subject_check_names_the_frontier_disagreement() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof) = fixture.ingest(raw1);
    let frontier1 = ingested1.frontier();
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let current = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .unwrap()
        .clone();
    let (ingested2, _proof2) = fixture.ingest(raw2);
    let frontier2 = ingested2.frontier();
    assert!(
        ingested2.matches_admission(&current),
        "the second admission is the second quantum's own"
    );
    {
        let coordinator = &mut fixture.real.scene.coordinator;
        let (_, owner) = coordinator.prepared_joint_parts().unwrap();
        ingested2
            .disposition_s1only_original(owner.adapter_mut(), &fixture.producers, &current)
            .expect("the current admission marks")
            .consume_for(&current)
            .expect("the mark commits");
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(frontier2),
        None,
        "the mark agrees with the audit check"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_s1only_mismatch_detail(frontier1),
        Some("end_frontier"),
        "the older frontier names its check"
    );
}

/// Counter twin: audits count every call and refusals split by the
/// first running re-arm. Two undisposed audits with a re-arm note
/// between them count 2 audits, 1 refusal before and 1 after.
#[test]
fn joint_audit_subject_counters_split_refusals_by_first_rearm() {
    let mut fixture = JointScene::for_audit(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw = fixture.prepare(1);
    let (ingested, _proof) = fixture.ingest(raw);
    let attached = audit_handoff::attachment(&mut fixture);
    let (ingested, reason) = match fixture.real.scene.coordinator.audit_ingested_quantum(
        ingested,
        &fixture.producers,
        &attached,
        &BirthFault,
    ) {
        Err(refusal) => refusal,
        Ok(_) => panic!("the pre-claim audit refuses undisposed"),
    };
    assert_eq!(
        reason,
        RawQuantumRefusal::H3Undisposed,
        "the pre-claim audit refuses undisposed"
    );
    fixture.real.scene.coordinator.note_joint_running_rearm();
    let (_ingested, reason) = match fixture.real.scene.coordinator.audit_ingested_quantum(
        ingested,
        &fixture.producers,
        &attached,
        &BirthFault,
    ) {
        Err(refusal) => refusal,
        Ok(_) => panic!("the second audit refuses the same way"),
    };
    assert_eq!(
        reason,
        RawQuantumRefusal::H3Undisposed,
        "the second audit refuses the same way"
    );
    let diagnosis = fixture
        .real
        .scene
        .coordinator
        .joint_audit_subject_diagnosis();
    assert_eq!(diagnosis.marks, 0, "no staging mark ran");
    assert_eq!(diagnosis.audits, 2, "both audits count");
    assert_eq!(
        diagnosis.refusals_before_first_rearm, 1,
        "the first refusal predates the re-arm"
    );
    assert_eq!(
        diagnosis.refusals_after_first_rearm, 1,
        "the second refusal follows it"
    );
}

impl JointScene {
    fn new(providers: usize) -> Self {
        Self::from_held(
            HeldProviders::with_functions(
                providers,
                &["C_SignInit", "C_SignUpdate", "C_SignFinal"],
            ),
            None,
        )
    }

    fn for_audit(providers: usize) -> Self {
        let (held, attached) = HeldProviders::with_attachment(
            providers,
            &["C_SignInit", "C_SignUpdate", "C_SignFinal"],
        );
        Self::from_held(held, Some(attached))
    }

    fn from_held(held: HeldProviders, attach: Option<AttestedSubset>) -> Self {
        let real = RealScene::from_held(held);
        let attached = attach.map(|subset| {
            crate::attach::seal_test_attachment(
                subset,
                real.lane.domain(),
                real.lane.subset().pins(),
            )
        });
        let events = EventsDomain::test_standin(0xb301);
        let producers = SessionDrainProducers::test_pair(real.lane.domain(), events.clone());
        Self {
            real,
            producers,
            // Test-only wire: 8,192 records, so saturation tests can
            // stage multi-quantum backlogs (matches the ScriptedRecords
            // ring window; production EVENTS is 32 MiB).
            drain: EventDrain::over_domain(ScriptedRecords::records([], 8192), events),
            attached,
        }
    }

    fn bind(&mut self, pid: u32, image: ImageIdentity, files: &[u32]) -> CallerId {
        let caller = self.real.bind(pid, image, files[0] as usize);
        self.admit_providers(pid, caller, files);
        caller
    }

    fn admit_providers(&mut self, pid: u32, caller: CallerId, files: &[u32]) {
        for file in files {
            let candidate = self
                .real
                .scene
                .coordinator
                .prepare_legacy_semantic_candidate(caller, self.real.lane.domain())
                .expect("the actual caller retains its original custody");
            assert!(Arc::ptr_eq(
                &candidate.pin(),
                &self.real.h0.0.borrow().io.targets[&pid].0,
            ));
            let slot = self.real.h0.0.borrow().io.slot(*file, "C_SignInit");
            let prepared = self
                .real
                .lane
                .prepare_caller_admission(
                    candidate.pin(),
                    slot,
                    &self.real.modules[*file as usize].0,
                    |bytes| {
                        self.real
                            .scene
                            .coordinator
                            .registry()
                            .reserve_semantic_storage(bytes)
                    },
                )
                .expect("actual H0 receipt and retained provider validate");
            let (receipt, result) = self
                .real
                .scene
                .coordinator
                .consume_semantic_admission(candidate, prepared, None);
            self.real.lane.deliver_admission_receipt(receipt);
            result.expect("the real provider admission consumer accepts this exact file");
            let endpoint = self.real.h0.0.borrow().io.endpoint(slot).unwrap();
            assert!(
                self.real
                    .scene
                    .coordinator
                    .semantic_bindings()
                    .get(caller)
                    .unwrap()
                    .provider_for_endpoint(endpoint)
                    .is_some(),
                "the positive uses actual provider authority, not the legacy reference fallback"
            );
        }
    }

    fn push(&mut self, pid: u32, file: u32, name: &str, sequence: u64) {
        let (begin, end) = self.encoded(pid, file, name, sequence);
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original pair for a modeled object function whose END needs
    /// its real object tail (absent tails ride only non-object
    /// functions). Only the two fixture functions used by the
    /// unclaimable-disposal negatives are shaped here.
    fn push_object(&mut self, pid: u32, file: u32, name: &str, sequence: u64) {
        use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_DESTROY, OBJECT_ACTION_GENERATE};
        let (mut begin, _) = self.encoded(pid, file, name, sequence);
        let end = match name {
            "C_DestroyObject" => {
                begin[88..96].copy_from_slice(&0x5151u64.to_le_bytes());
                begin[126] = 1;
                end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 10)
            }
            "C_GenerateKey" => {
                let mut end = end_bytes(&begin, OBJECT_ACTION_GENERATE, 0, ENTRY_NS + 10);
                // A successful generation mints its key: the result
                // word and status the CREATE-only forge leaves zero.
                end[424..432].copy_from_slice(&0x9090_9090_9090_9090u64.to_le_bytes());
                end[506] = 1;
                end
            }
            other => panic!("unsupported object fixture {other}"),
        };
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original pair for a modeled object function carrying an
    /// explicit return code. The disposal return-class negatives pose
    /// handle and session errors here.
    fn push_object_with_rv(&mut self, pid: u32, file: u32, name: &str, sequence: u64, rv: u64) {
        let (begin, end) = self.encoded_with_rv(pid, file, name, sequence, rv);
        self.drain.source_mut().push_record(begin.to_vec());
        self.drain.source_mut().push_record(end.to_vec());
    }

    /// One original physical pair; future-END tests retain these bytes only
    /// on the fixture stack until the same cursor actually receives END.
    ///
    /// The BEGIN carries the production entry-time words: the safe entry
    /// leaves a mechanism-bearing call at `MECH_NONE` with no mechanism
    /// capture state, and a call with no session argument
    /// (`C_Initialize`, `C_OpenSession`, `C_CloseAllSessions`,
    /// `C_Finalize`) at the absent word 0 with status 0. The END (and
    /// the H0 original decoded from it) carries the return rewrites of
    /// `capture_return_facts`: the mechanism VALUE, `SESSION_NONE` for a
    /// sessionless call and the returned `C_OpenSession` handle.
    fn encoded(&self, pid: u32, file: u32, name: &str, sequence: u64) -> ([u8; 224], [u8; 632]) {
        self.encoded_with_rv(pid, file, name, sequence, 0)
    }

    fn encoded_with_rv(
        &self,
        pid: u32,
        file: u32,
        name: &str,
        sequence: u64,
        rv: u64,
    ) -> ([u8; 224], [u8; 632]) {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_PAIR;
        use p11scope_ebpf_common::{MECH_NONE, SESSION_NONE};
        let held = self.real.h0.0.borrow();
        let io = &held.io;
        let image = io.targets[&pid].1;
        let slot = io.slot(file, name);
        let endpoint = io.endpoint(slot).unwrap();
        let (base, epoch, _) = io.scan_input(file);
        let init = name == "C_SignInit";
        let pair = name == "C_GenerateKeyPair";
        let input0 = match name {
            "C_SignInit" => Some((9, 1)),
            "C_GetAttributeValue" => Some((0x6161, 1)),
            _ => None,
        };
        // The mechanism read at return (CKM_RSA_PKCS_KEY_PAIR_GEN is 0).
        let returned_mechanism = match name {
            "C_SignInit" => Some(0x000d_u64),
            "C_GenerateKeyPair" => Some(0),
            _ => None,
        };
        let sessionless = matches!(
            name,
            "C_Initialize" | "C_OpenSession" | "C_CloseAllSessions" | "C_Finalize"
        );
        let mut begin = begin_bytes_shaped(
            u64::from(pid),
            sequence,
            function_id(name),
            0,
            (image.task_cookie, image.exec_id),
            if sessionless { 0 } else { 7 },
            if returned_mechanism.is_some() {
                MECH_NONE
            } else {
                0
            },
            capture::OUTPUT_NON_NULL | capture::MECHANISM_NONE,
            input0,
            None,
            0,
        );
        if sessionless {
            // H7 absent session: word 0, status 0.
            begin[125] = 0;
        }
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | u64::from(pid)).to_le_bytes());
        begin[48..56].copy_from_slice(&(sequence * 1_000).to_le_bytes());
        begin[56..64].copy_from_slice(&(base + endpoint.offset).to_le_bytes());
        begin[64..68].copy_from_slice(&epoch.to_le_bytes());
        begin[68..72].fill(0);
        begin[72..76].copy_from_slice(&(io.script.last_health.fault as u32).to_le_bytes());
        begin[76..78].copy_from_slice(&((file + 1) as u16).to_le_bytes());
        begin[104..108].copy_from_slice(&slot.to_le_bytes());
        // The original END retains this START's exact physical interval.
        let end = if name == "C_CreateObject" {
            end_bytes(
                &begin,
                p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
                rv,
                ENTRY_NS + 10,
            )
        } else if init {
            end_bytes(&begin, OBJECT_ACTION_ACCESS, rv, ENTRY_NS + 10)
        } else if pair {
            let mut end = end_bytes(&begin, OBJECT_ACTION_PAIR, rv, ENTRY_NS + 10);
            // Two VALUE result handles (public, private), distinct per call.
            end[424..432].copy_from_slice(&(0x9100 + 2 * sequence).to_le_bytes());
            end[432..440].copy_from_slice(&(0x9101 + 2 * sequence).to_le_bytes());
            end[506] = 1;
            end[507] = 1;
            end
        } else if name == "C_GetAttributeValue" {
            end_bytes_getattr(&begin, rv, ENTRY_NS + 10, &[])
        } else {
            end_bytes_absent(&begin, rv, ENTRY_NS + 10)
        };
        // The return rewrites at the END event's session (24 + 32),
        // mechanism (24 + 48) and capture (24 + 280) offsets. A failed
        // return cannot gain the mechanism value.
        let mut end = end;
        if let Some(mechanism) = returned_mechanism
            && p11scope_ebpf_common::return_allows_mechanism(rv)
        {
            end[72..80].copy_from_slice(&mechanism.to_le_bytes());
            end[304..308].copy_from_slice(
                &(capture::OUTPUT_NON_NULL | capture::MECHANISM_VALUE).to_le_bytes(),
            );
        }
        if sessionless {
            let returned =
                if name == "C_OpenSession" && p11scope_ebpf_common::return_allows_mechanism(rv) {
                    7
                } else {
                    SESSION_NONE
                };
            end[56..64].copy_from_slice(&returned.to_le_bytes());
        }
        (begin, end)
    }

    fn prepare(&mut self, count: usize) -> RawJointQuantum {
        self.prepare_with_fault(count, &BirthFault)
    }

    fn prepare_with_fault(
        &mut self,
        count: usize,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) -> RawJointQuantum {
        let raw = self.collect_with_fault(fault);
        assert_eq!(
            raw.h0_input(self.real.lane.domain(), 64).unwrap().0.len(),
            count
        );
        self.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = self.real.tick();
        self.prepare_batch(batch, count);
        self.real.h0.0.borrow_mut().collected.take().unwrap()
    }

    fn collect_with_fault(
        &mut self,
        fault: &impl crate::semantics_objects::journal::FaultEpoch,
    ) -> RawJointQuantum {
        let reserve = self
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        RawJointQuantum::collect_bounded_with_adapter(
            &mut self.drain,
            &publish_object_descriptors(),
            64,
            None,
            fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            self.real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
        )
        .expect("actual persistent cursor collection")
    }

    fn prepare_batch(&mut self, batch: SemanticBatch, count: usize) {
        assert_eq!(self.real.h0.0.borrow().last_calls.len(), count);
        self.real.scene.coordinator.stage_semantic_batch(batch);
        self.real
            .scene
            .coordinator
            .prepare_staged_semantic_batch(&mut self.real.lane, None)
            .unwrap();
        assert_eq!(
            self.real
                .scene
                .coordinator
                .prepared_semantic_batch()
                .unwrap()
                .admissions()
                .count(),
            count,
            "every physical original survived actual H0 and current receipt validation"
        );
    }

    fn ingest(&mut self, raw: RawJointQuantum) -> (IngestedRaw, JournalDomainProof) {
        let (ingested, proof, _) = self.ingest_with_grant(raw);
        (ingested, proof)
    }

    fn ingest_with_grant(
        &mut self,
        raw: RawJointQuantum,
    ) -> (IngestedRaw, JournalDomainProof, SessionDrainGrant) {
        let (prepared, owner) = self.real.scene.coordinator.prepared_joint_parts().unwrap();
        let before = owner.adapter().invocation_claims_for_test();
        let input = prepared.next_admission().unwrap();
        let proof = owner.adapter_mut().bind_admitted_key(input).unwrap();
        let grant = SessionDrainGrant::observe(&self.producers, input).unwrap();
        owner.adapter_mut().bind_session_drain(&grant).unwrap();
        let ingested = raw
            .ingest(owner.adapter_mut(), &self.producers, &grant)
            .unwrap_or_else(|(_, reason)| panic!("original ingestion: {reason:?}"));
        assert_eq!(
            owner.adapter().invocation_claims_for_test(),
            before,
            "initial key binding and original raw ingestion grant no invocation claims"
        );
        (ingested, proof, grant)
    }

    fn assert_claims(&self, expected: &[(u64, JournalDomainProof)]) {
        let (count, originals) = self
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test();
        assert_eq!(count, expected.len(), "canonical adapter claim census");
        assert_eq!(
            originals.as_slice(),
            expected,
            "actual stored original ordinals and keys"
        );
    }

    fn finish(&mut self, count: usize, maximum: u64) {
        for _ in 0..count {
            assert!(
                self.real
                    .scene
                    .coordinator
                    .stage_next_prepared_admission(false, true)
            );
        }
        assert!(
            !self
                .real
                .scene
                .coordinator
                .stage_next_prepared_admission(false, true)
        );
        assert!(
            self.real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&self.real.lane)
        );
        assert!(
            !self
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&self.real.lane)
        );
        assert!(matches!(
            self.real.scene.coordinator.take_h3_disposition(),
            H3DispositionEvidence::Clean { staged_max, pending_floor: None } if staged_max == maximum
        ));
        self.real
            .scene
            .coordinator
            .commit_batch_with_semantics(false, Some(&mut self.real.lane))
            .unwrap();
    }
}

#[test]
fn joint_prepared_all_originals_claim_after_actual_ingest_once() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    for (sequence, function) in ["C_SignInit", "C_SignUpdate", "C_SignUpdate", "C_SignFinal"]
        .into_iter()
        .enumerate()
    {
        fixture.push(pid, 0, function, sequence as u64 + 1);
    }
    let raw = fixture.prepare(4);
    fixture.assert_claims(&[]);
    let originals: Vec<_> = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .map(|input| (input.h0_ordinal(), input.s1_facts().function.clone()))
        .collect();
    assert_eq!(
        originals,
        [
            (1, "C_SignInit"),
            (2, "C_SignUpdate"),
            (3, "C_SignUpdate"),
            (4, "C_SignFinal")
        ]
        .map(|(at, name)| (at, name.to_owned()))
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    assert!(matches!(
        fixture.real.scene.coordinator.take_h3_disposition(),
        H3DispositionEvidence::Clean {
            staged_max: 0,
            pending_floor: None
        }
    ));
    let (ingested, proof) = fixture.ingest(raw);
    fixture.assert_claims(&[]);
    for ordinal in 1..=4 {
        let (actual, claim) = fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested)
            .unwrap()
            .expect("one original claim");
        assert_eq!(actual, ordinal);
        assert_eq!(claim, Ok(proof));
        fixture.assert_claims(
            &(1..=ordinal)
                .map(|original| (original, proof))
                .collect::<Vec<_>>(),
        );
        assert!(
            !fixture
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&fixture.real.lane)
        );
        if ordinal != 4 {
            assert!(
                !fixture
                    .real
                    .scene
                    .coordinator
                    .stage_next_prepared_admission(false, true),
                "no original stages before all sibling claim decisions"
            );
        }
    }
    for _ in 0..2 {
        assert!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap()
                .is_none()
        );
        fixture.assert_claims(
            &(1..=4)
                .map(|original| (original, proof))
                .collect::<Vec<_>>(),
        );
    }
    fixture.finish(4, 4);
    assert_eq!(
        operation_edge_rows(&fixture.real.scene),
        vec![(Some(4), 0, false, 1, 1)]
    );
}

#[test]
fn joint_prepared_foreign_or_old_raw_proof_never_claims() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    let caller = fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw = fixture.prepare(1);
    fixture.assert_claims(&[]);
    let (first, proof) = fixture.ingest(raw);
    fixture.assert_claims(&[]);
    let foreign = SessionDrainProducers::test_pair(
        fixture.producers.native_domain(),
        EventsDomain::test_standin(fixture.producers.events_id()),
    );
    for _ in 0..2 {
        assert_eq!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&foreign, &first),
            Err(RawQuantumRefusal::ForeignCapture)
        );
        fixture.assert_claims(&[]);
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .next_admission()
            .unwrap()
            .h0_ordinal(),
        1
    );
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission(false, true)
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &first)
            .unwrap(),
        Some((1, Ok(proof)))
    );
    fixture.assert_claims(&[(1, proof)]);
    fixture.finish(1, 1);

    fixture.push(pid, 0, "C_SignUpdate", 2);
    let next_raw = fixture.prepare(1);
    // The old proof still has the adapter's current frontier here. Only its
    // actual original allocation distinguishes this later prepared sibling.
    assert_eq!(
        first.validate_owner(
            fixture.real.scene.coordinator.joint_capture().adapter(),
            &fixture.producers
        ),
        Ok(())
    );
    // The ingest is older than the prepared admission, so the sibling has
    // no consistent original against it. It is retained as plain S1 once
    // and the scan continues; it never yields a claim from the old proof.
    for _ in 0..2 {
        assert_eq!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&fixture.producers, &first),
            Ok(None)
        );
        fixture.assert_claims(&[(1, proof)]);
        let prepared = fixture
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap();
        assert_eq!(
            prepared.next_admission().unwrap().h0_ordinal(),
            2,
            "the retained sibling stays prepared at its position"
        );
        assert_eq!(
            prepared.next_admission().unwrap().plain_s1_cause(),
            Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unclaimable),
            "one old-proof scan retains the newer sibling under one cause"
        );
    }
    let (next, _next_proof) = fixture.ingest(next_raw);
    for _ in 0..2 {
        assert_eq!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&fixture.producers, &first),
            Err(RawQuantumRefusal::StaleFrontier)
        );
        fixture.assert_claims(&[(1, proof)]);
    }
    // The claim decision is one-shot: the correct ingest cannot reclaim
    // the sibling already retained as plain S1, and records no claim.
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &next)
            .unwrap(),
        None
    );
    fixture.assert_claims(&[(1, proof)]);
    fixture.finish(1, 2);
    assert_eq!(
        operation_edge_rows(&fixture.real.scene),
        vec![(Some(2), 0, false, 1, 0)]
    );
    // No feed ever entered FeedMode::Joint here, so capture-wide Joint
    // accounting is still inactive when the retained sibling reduces.
    // The S1-direct reduction still records its one counted gap, naming
    // this caller and the exact retained cause.
    let registry = fixture.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    let retained_gaps = registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| gap.subject == "Joint key operations unavailable; retained S1")
        .collect::<Vec<_>>();
    assert_eq!(
        retained_gaps.len(),
        1,
        "the pre-Joint-feed retained call records exactly one counted gap"
    );
    assert_eq!(
        retained_gaps[0].caller,
        Some(caller),
        "the retained-S1 gap names the caller"
    );
    assert_eq!(
        retained_gaps[0].reason, "joint_unclaimable_claim_history_loss",
        "the retained-S1 gap names the exact cause"
    );
}

#[test]
fn joint_prepared_claims_every_adjacent_provider_and_caller_original() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let child = OwnedStoppedChild::new();
    let pid = std::process::id();
    let mut fixture = JointScene::new(2);
    fixture.bind(pid, image(7), &[0, 1]);
    fixture.bind(child.id(), image(8), &[1]);
    fixture.push(pid, 0, "C_SignInit", 1);
    fixture.push(pid, 1, "C_SignInit", 2);
    fixture.push(child.id(), 1, "C_SignInit", 1);
    let raw = fixture.prepare(3);
    fixture.assert_claims(&[]);
    let (ingested, first_proof) = fixture.ingest(raw);
    fixture.assert_claims(&[]);
    let mut proofs = Vec::new();
    for ordinal in 1..=3 {
        let (actual, proof) = fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested)
            .unwrap()
            .expect("actual provider/caller admission");
        assert_eq!(actual, ordinal);
        proofs.push(proof.unwrap());
        fixture.assert_claims(
            &proofs
                .iter()
                .enumerate()
                .map(|(at, proof)| (at as u64 + 1, *proof))
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(proofs[0], first_proof);
    assert_ne!(
        proofs[0], proofs[1],
        "adjacent provider keeps its actual router key"
    );
    assert_ne!(proofs[1], proofs[2], "the next actual caller keeps its key");
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested)
            .unwrap()
            .is_none()
    );
    fixture.assert_claims(&[(1, proofs[0]), (2, proofs[1]), (3, proofs[2])]);
    fixture.finish(3, 3);
    let rows = operation_edge_rows(&fixture.real.scene);
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| *row == (Some(1), 0, false, 1, 0)));
}

#[test]
fn joint_prepared_key_binding_alone_does_not_claim_original() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw = fixture.prepare(1);
    fixture.assert_claims(&[]);
    let (ingested, bound) = fixture.ingest(raw);
    for _ in 0..2 {
        let (prepared, owner) = fixture
            .real
            .scene
            .coordinator
            .prepared_joint_parts()
            .unwrap();
        assert_eq!(
            owner
                .adapter_mut()
                .bind_admitted_key(prepared.next_admission().unwrap()),
            Ok(bound),
            "the actual key-only port returns the same proof without claiming"
        );
        fixture.assert_claims(&[]);
        assert!(
            !fixture
                .real
                .scene
                .coordinator
                .stage_next_prepared_admission(false, true)
        );
        assert!(
            !fixture
                .real
                .scene
                .coordinator
                .finish_prepared_semantic_batch(&fixture.real.lane)
        );
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested)
            .unwrap(),
        Some((1, Ok(bound)))
    );
    fixture.assert_claims(&[(1, bound)]);
    for _ in 0..2 {
        assert!(
            fixture
                .real
                .scene
                .coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap()
                .is_none()
        );
        fixture.assert_claims(&[(1, bound)]);
    }
    fixture.finish(1, 1);
    assert_eq!(operation_edge_rows(&fixture.real.scene)[0].0, Some(1));
}

/// One modeled call as a bare ordinary row: the END payload of a
/// shaped pair, without its journal BEGIN. A drain fed only these
/// rows stages no journal opens: the feed-less session shape.
fn push_bare_sign_init(fixture: &mut JointScene, pid: u32, sequence: u64) {
    push_bare_call(fixture, pid, "C_SignInit", sequence);
}

/// One modeled call as a bare ordinary row for any held function.
fn push_bare_call(fixture: &mut JointScene, pid: u32, name: &str, sequence: u64) {
    let (_, end) = fixture.encoded(pid, 0, name, sequence);
    let payload = match decode_journal_record(&end, &publish_object_descriptors()) {
        Some(JournalRecord::End(end)) => end.payload_base(),
        other => panic!("the shaped END decodes: {other:?}"),
    };
    fixture
        .drain
        .source_mut()
        .push_record(record_bytes(&payload));
}

/// Feed-less bench: an unlinked session (no journal BEGIN feed) over
/// bare ordinary rows. Past the 2048-entry claim store the per-claim
/// cost must stay flat: no prune work is billed and no claim is
/// refused, because a session that can never stage a BEGIN can never
/// consume a fingerprint claim.
#[test]
fn joint_keepup_feedless_claim_cost_flat_past_cap() {
    const PER_QUANTUM: usize = 64;
    const QUANTA: usize = 33;
    const TOTAL: usize = PER_QUANTUM * QUANTA;
    const {
        assert!(TOTAL > 2_048, "the bench must cross the claim cap");
    }
    let mut fixture = JointScene::new(1);
    let events = fixture.drain.consumption_cut().unwrap().events().clone();
    fixture.producers =
        SessionDrainProducers::test_pair_unlinked(fixture.real.lane.domain(), events);
    assert!(
        !fixture.producers.journal_linked(),
        "the bench session links no journal producer"
    );
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    let mut sequence = 0u64;
    let mut total_ok = 0usize;
    let mut total_err = 0usize;
    for _ in 0..QUANTA {
        // The scripted drain counts takes against its bound for the
        // whole scene, not per quantum: cover this quantum's rows.
        fixture.drain.source_mut().bound += PER_QUANTUM;
        for _ in 0..PER_QUANTUM {
            sequence += 1;
            push_bare_sign_init(&mut fixture, pid, sequence);
        }
        let raw = fixture.prepare(PER_QUANTUM);
        let (ingested, _) = fixture.ingest(raw);
        {
            let coordinator = &mut fixture.real.scene.coordinator;
            while let Some((_, claim)) = coordinator
                .claim_next_prepared_admission(&fixture.producers, &ingested)
                .unwrap()
            {
                if claim.is_ok() {
                    total_ok += 1;
                } else {
                    total_err += 1;
                }
            }
        }
        fixture.finish(PER_QUANTUM, sequence);
    }
    assert_eq!(total_ok + total_err, TOTAL, "every modeled call is claimed");
    assert_eq!(
        total_err, 0,
        "feed-less claims are never billed past the cap"
    );
    assert_eq!(total_ok, TOTAL);
    let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
    assert!(
        adapter.retained_starts_for_test().is_empty(),
        "bare rows stage no journal BEGINs"
    );
    assert_eq!(
        adapter.invocation_claims_for_test().0,
        0,
        "no claim-store growth without a feed"
    );
    assert_eq!(
        adapter.test_claim_costs_for_test(),
        (0, 0, 0),
        "no fingerprint-claim work without a feed"
    );
}

/// One unlinked joint scene: the session links no journal producer,
/// so its drain can never carry a journal BEGIN feed.
fn unlinked_feedless_scene() -> JointScene {
    let mut fixture = JointScene::new(1);
    let events = fixture.drain.consumption_cut().unwrap().events().clone();
    fixture.producers =
        SessionDrainProducers::test_pair_unlinked(fixture.real.lane.domain(), events);
    assert!(
        !fixture.producers.journal_linked(),
        "the differential session links no journal producer"
    );
    fixture
}

/// Public outputs of one feed-less quantum: joins, gaps, counts and
/// staged edges. Claim results ride along for the below-cap exact
/// comparison; the claim store itself is excluded by design.
struct FeedlessQuantumView {
    admissions: Vec<(u64, String)>,
    claims: Vec<(u64, Result<JournalDomainProof, AttestationRefusal>)>,
    births_installed: usize,
    staged: usize,
    h3_max: u64,
    h3_floor: Option<u64>,
    revision: u64,
    gaps: Vec<crate::discovery::caller_registry::RegistryGap>,
    repeats: Vec<u64>,
    feeds: usize,
    edges: Vec<(Option<u64>, u64, bool, u64, u64)>,
}

/// Run one feed-less quantum on one arm through the production
/// phase order (claim, births, staging with disposition, finish,
/// commit) and snapshot its public outputs.
fn run_feedless_quantum(
    arm: &mut JointScene,
    calls: &[(&str, u64)],
    legacy_claims: bool,
) -> FeedlessQuantumView {
    use crate::inventory_semantics::RetainedJointBirths;

    arm.drain.source_mut().bound += calls.len();
    let pid = std::process::id();
    for (name, sequence) in calls {
        push_bare_call(arm, pid, name, *sequence);
    }
    let raw = arm.prepare(calls.len());
    if legacy_claims {
        arm.real
            .scene
            .coordinator
            .set_prepared_legacy_claims_for_test(true);
    }
    let (mut ingested, _) = arm.ingest(raw);
    let admissions: Vec<(u64, String)> = arm
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .map(|input| (input.h0_ordinal(), input.s1_facts().function.clone()))
        .collect();
    let mut claims = Vec::new();
    {
        let coordinator = &mut arm.real.scene.coordinator;
        while let Some((ordinal, claim)) = coordinator
            .claim_next_prepared_admission(&arm.producers, &ingested)
            .unwrap()
        {
            claims.push((ordinal, claim));
        }
    }
    {
        // Every recorded Ok proof binds its exact admission: the
        // skip arm's bind-only proof is genuine, not manufactured.
        let prepared = arm
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap();
        for (ordinal, result) in &claims {
            if let Ok(proof) = result {
                let input = prepared
                    .admissions()
                    .find(|input| input.h0_ordinal() == *ordinal)
                    .expect("a claimed ordinal was admitted");
                assert!(
                    proof.matches_admitted(input),
                    "the recorded proof binds its exact admission"
                );
            }
        }
    }
    let mut births = RetainedJointBirths::new();
    let disposition = arm
        .real
        .scene
        .coordinator
        .prepare_joint_births(
            &ingested,
            &arm.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("unlinked births never reach native consume"),
        )
        .unwrap();
    let mut staged = 0usize;
    {
        let coordinator = &mut arm.real.scene.coordinator;
        while coordinator
            .stage_next_prepared_admission_with_disposition(&arm.producers, &mut ingested)
            .unwrap()
        {
            staged += 1;
        }
    }
    assert!(
        arm.real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&arm.real.lane)
    );
    let (h3_max, h3_floor) = match arm.real.scene.coordinator.take_h3_disposition() {
        H3DispositionEvidence::Clean {
            staged_max,
            pending_floor,
        } => (staged_max, pending_floor),
        other => panic!("the feed-less quantum stages clean H3, not {other:?}"),
    };
    arm.real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut arm.real.lane))
        .unwrap();
    let registry = arm.real.scene.coordinator.registry();
    FeedlessQuantumView {
        admissions,
        claims,
        births_installed: disposition.installed,
        staged,
        h3_max,
        h3_floor,
        revision: registry.published_revision(),
        gaps: registry.gaps().to_vec(),
        repeats: registry.gap_repeats().to_vec(),
        feeds: registry.joint_feeds(),
        edges: operation_edge_rows(&arm.real.scene),
    }
}

/// Differential over randomized feed-less sequences: the legacy arm
/// files fingerprint claims (the old path, forced per batch) while
/// the skip arm binds keys only. Joins, gaps, counts and staged
/// edges must match every quantum; only the claim store diverges.
/// `fixed_count` pins the quantum size for the past-cap leg.
fn feedless_differential_sequences(seed: u64, quanta: usize, fixed_count: Option<usize>) {
    let mut legacy = unlinked_feedless_scene();
    let mut skipped = unlinked_feedless_scene();
    let pid = std::process::id();
    legacy.bind(pid, image(7), &[0]);
    skipped.bind(pid, image(7), &[0]);
    let mut rng = KeepupRng::new(seed);
    let mut sequence = 0u64;
    let mut total = 0usize;
    for quantum in 0..quanta {
        let count = fixed_count.unwrap_or_else(|| 1 + rng.below(64) as usize);
        let mut calls = Vec::with_capacity(count);
        for _ in 0..count {
            sequence += 1;
            let name = match rng.below(3) {
                0 => "C_SignInit",
                1 => "C_SignUpdate",
                _ => "C_SignFinal",
            };
            calls.push((name, sequence));
        }
        let old = run_feedless_quantum(&mut legacy, &calls, true);
        let new = run_feedless_quantum(&mut skipped, &calls, false);
        assert_eq!(
            new.admissions, old.admissions,
            "seed {seed} quantum {quantum}: identical admissions"
        );
        assert_eq!(
            new.claims.len(),
            old.claims.len(),
            "seed {seed} quantum {quantum}: every admission is claimed on both arms"
        );
        for (index, ((at_old, res_old), (at_new, res_new))) in
            old.claims.iter().zip(new.claims.iter()).enumerate()
        {
            assert_eq!(
                at_new, at_old,
                "seed {seed} quantum {quantum}: identical claim ordinals"
            );
            // Proofs bind their own session's domain, so only the
            // result shapes compare across arms; within-arm proof
            // genuineness is pinned at claim time above.
            if total + index < 5_120 {
                assert!(
                    res_old.is_ok() && res_new.is_ok(),
                    "seed {seed} quantum {quantum}: below-cap claims succeed on both arms"
                );
            } else {
                assert_eq!(
                    *res_old,
                    Err(AttestationRefusal::ClaimsExhausted),
                    "seed {seed} quantum {quantum}: the legacy arm bills past the cap"
                );
                assert!(
                    res_new.is_ok(),
                    "seed {seed} quantum {quantum}: the skip arm never bills"
                );
            }
        }
        total += count;
        assert_eq!(
            new.births_installed, 0,
            "seed {seed} quantum {quantum}: the skip arm installs no births"
        );
        assert_eq!(
            new.births_installed, old.births_installed,
            "seed {seed} quantum {quantum}: identical joins"
        );
        assert_eq!(
            new.staged, count,
            "seed {seed} quantum {quantum}: the skip arm stages every call"
        );
        assert_eq!(
            new.staged, old.staged,
            "seed {seed} quantum {quantum}: identical staged counts"
        );
        assert_eq!(
            (new.h3_max, new.h3_floor),
            (old.h3_max, old.h3_floor),
            "seed {seed} quantum {quantum}: identical H3 disposition"
        );
        assert_eq!(
            new.h3_max, sequence,
            "seed {seed} quantum {quantum}: H3 covers every staged position"
        );
        assert_eq!(
            new.revision, old.revision,
            "seed {seed} quantum {quantum}: identical published revisions"
        );
        assert_eq!(
            new.gaps, old.gaps,
            "seed {seed} quantum {quantum}: identical gaps"
        );
        assert!(
            new.gaps
                .iter()
                .any(|gap| gap.reason == "joint_journal_unavailable"),
            "seed {seed} quantum {quantum}: the unlinked disclosure is present, so the gap comparison is non-vacuous"
        );
        assert_eq!(
            new.repeats, old.repeats,
            "seed {seed} quantum {quantum}: identical gap repeats"
        );
        assert_eq!(
            new.feeds, old.feeds,
            "seed {seed} quantum {quantum}: identical joint feeds"
        );
        assert_eq!(
            new.edges, old.edges,
            "seed {seed} quantum {quantum}: identical staged edges"
        );
        assert!(
            !new.edges.is_empty(),
            "seed {seed} quantum {quantum}: staged edges exist, so the edge comparison is non-vacuous"
        );
    }
    if fixed_count.is_some() {
        assert!(total > 5_120, "the past-cap leg must cross the claim cap");
    }
    // Both arms staged no journal BEGINs (genuinely feed-less) while
    // only the legacy arm filled the claim store: this pins the
    // switch live on both sides.
    for (label, arm, expect_stored) in
        [("legacy", &legacy, total.min(5_120)), ("skip", &skipped, 0)]
    {
        let adapter = arm.real.scene.coordinator.joint_capture().adapter();
        assert!(
            adapter.retained_starts_for_test().is_empty(),
            "{label} arm: bare rows stage no journal BEGINs"
        );
        assert_eq!(
            adapter.invocation_claims_for_test().0,
            expect_stored,
            "{label} arm: claim-store census"
        );
    }
    assert_eq!(
        legacy
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .test_claim_costs_for_test(),
        (total as u64, total, 0),
        "the legacy arm bills fingerprint work per claim, with no prune while keys live"
    );
    assert_eq!(
        skipped
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .test_claim_costs_for_test(),
        (0, 0, 0),
        "the skip arm files no fingerprint claims"
    );
}

/// Feed-less skip differential: randomized bare-row sequences give
/// identical public outputs on the legacy and skip arms, including
/// one leg past the 2048-entry claim cap. Claim-store internals are
/// the only allowed divergence.
#[test]
fn joint_keepup_feedless_skip_matches_legacy_public_outputs() {
    for seed in [
        0x1234_5678_9abc_def1,
        0xdead_beef_cafe_f00d,
        0x0bad_f00d_5eed_1234,
    ] {
        feedless_differential_sequences(seed, 5, None);
    }
    feedless_differential_sequences(0xfeed_1e55_ca1c_u64, 81, Some(64));
}
