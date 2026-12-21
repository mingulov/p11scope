
/// Retention twin for the verbose-only audit diagnostic: an audit
/// preflight refusal keeps its internal code (`Resource` under pool
/// pressure) for the diagnostic line, while a native-construction
/// refusal keeps none; each re-arm consumes its latch and clears the
/// code, so no later stop can show a stale one. One recovery closes
/// both re-arms: a service-path publish leaves the demand for the
/// commit-poll path to take, so a second `begin_commit` would refuse.
#[test]
fn joint_machine_auditing_preflight_refusal_retains_its_code() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_auditing();
    assert_eq!(
        fixture.machine.audit_refusal(),
        None,
        "no refusal yet, no code"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let snapshot = registry.semantic_resource_snapshot();
    let hog = registry
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
        .expect("the test fills the remaining pool");
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the audit's refused reservation latches the running machine"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert_eq!(
        fixture.machine.audit_refusal(),
        Some("Resource"),
        "the preflight refusal keeps its internal code"
    );
    drop(hog);
    assert_eq!(fixture.rearm("semantic_unavailable"), Some(false));
    assert_eq!(
        fixture.machine.audit_refusal(),
        None,
        "the re-arm consumed the latch it names"
    );
    // The other Auditing source: the native construction refused, so
    // no audit code exists.
    fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 3);
    assert_eq!(
        fixture.machine.audit_refusal(),
        None,
        "a native-construction refusal carries no audit code"
    );
    assert_eq!(fixture.rearm("semantic_unavailable"), Some(false));
    assert_eq!(fixture.machine.audit_refusal(), None);
    fixture.assert_recovers("after retained-code re-arms", 4);
    assert_eq!(
        fixture.machine.audit_refusal(),
        None,
        "the recovery shows no stale code"
    );
}

/// Failure twin at the audit step: a permanent refusal keeps the
/// latch and disposes nothing (raw quantum and H3 slot still held for
/// the hold). The eligibility comes from the latch itself, so an
/// earlier successful Auditing re-arm leaves no stale admission.
#[test]
fn joint_machine_auditing_permanent_refusal_keeps_the_latch() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 2);
    assert_eq!(fixture.rearm("semantic_unavailable"), Some(false));
    fixture.refuse_at_auditing_with(
        SemanticRefusal::Attachment(crate::inventory_semantics::AttachmentSite::JointDomain),
        3,
    );
    assert_eq!(fixture.rearm("semantic_attachment"), None);
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::NotTransient),
        "the stop names the permanent refusal"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::JointDomain
        )),
        "the latch stands for the hold"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert!(fixture.h3_pending(), "the H3 slot stays for the hold");
    assert!(fixture.scene.real.scene.coordinator.publication_pending());
    assert_eq!(fixture.machine.running_rearms_for_test(), 1);
    assert_eq!(
        fixture.rearm("semantic_attachment"),
        None,
        "a refused re-arm stays refused"
    );
    assert_eq!(
        fixture
            .all_gap_subjects()
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        1,
        "only the transient was continued past"
    );
}

/// Failure twin for a foreign-held H3 slot at the audit step: the
/// namespace's untaken disposition is bound to producers no live
/// machine holds (posed: no production path binds foreign producers,
/// the lane domain pins the machine's pair), so the audit preflight
/// refuses and the re-arm stops instead of continuing past a slot it
/// cannot take. The abandon already ran, so the hold finds the
/// publication as-is and the stop names the stuck slot.
#[test]
fn joint_machine_auditing_foreign_h3_hold_refuses_the_rearm() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_auditing();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .pose_foreign_h3_hold_for_test();
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the preflight's foreign-hold refusal latches the running machine"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the refused quantum's publication stands before the re-arm"
    );
    assert_eq!(fixture.rearm("semantic_unavailable"), None);
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::H3SlotHeld),
        "the stop names the foreign-held H3 slot"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert!(fixture.h3_pending(), "the foreign slot stays untaken");
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon ran before the refusal, so the hold finds no publication"
    );
    assert_eq!(fixture.machine.running_rearms_for_test(), 0);
    let subjects = fixture.all_gap_subjects();
    assert!(
        subjects
            .iter()
            .any(|seen| seen == "unfinished joint publication abandoned"),
        "the abandon is named: {subjects:?}"
    );
    assert!(
        !subjects.iter().any(|seen| seen == QUANTUM_ABANDONED),
        "no re-arm is named: {subjects:?}"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "a refused re-arm stays refused"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
}

/// Guard twin for the Auditing-phase re-arm order: nothing ever
/// stages before apply, so an Auditing-phase re-arm always finds an
/// empty touched set and its stuck-session discard is a no-op — the
/// foreign-hold refusal below moves no staged or disposed history.
/// If Auditing ever stages, this fails loudly and the discard/H3-gate
/// order must be revisited.
#[test]
fn joint_machine_auditing_foreign_h3_hold_discards_nothing() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_auditing();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .pose_foreign_h3_hold_for_test();
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the preflight's foreign-hold refusal latches the running machine"
    );
    assert_eq!(
        fixture.staged_total(),
        0,
        "nothing stages before apply: the discard has no history to take"
    );
    let disposed_before = fixture.disposed_total();
    assert_eq!(fixture.rearm("semantic_unavailable"), None);
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::H3SlotHeld),
        "the stop names the foreign-held H3 slot"
    );
    assert_eq!(
        fixture.staged_total(),
        0,
        "the refused re-arm stages nothing"
    );
    assert_eq!(
        fixture.disposed_total(),
        disposed_before,
        "the refused re-arm disposes nothing"
    );
}

/// Back-to-back twin at the audit step: two consecutive Auditing
/// refusals re-arm without a recovery between them. The first void is
/// still pending when the second void applies, so the pending-void
/// guard keeps the first and drops the second's failure record; the
/// recovery then delivers the first, drains the pending void, and
/// publishes, with every call accounted across both re-arms.
#[test]
fn joint_machine_auditing_back_to_back_rearms_recover_and_drain_the_void() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.assert_no_staged_calls("the prime publish");
    let baseline_returns = fixture.api_returns_total();
    let reduced = fixture.reduced_for(0);
    let disposed_prime = fixture.disposed_total();
    let direct_prime = fixture.direct_fallback_total();
    let unknown_before = fixture.unknown_terminals();
    // First interruption: refuse at Auditing, re-arm. Nothing is
    // voided yet: the re-arm only breaks the stream.
    fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 2);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the first Auditing refusal re-arms"
    );
    assert_eq!(fixture.machine.running_rearms_for_test(), 1);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the first re-arm breaks the stream but voids nothing yet"
    );
    // Second interruption without a recovery between: the second
    // quantum's collect voids the first quantum's open keys, so a
    // void is already pending when its audit refuses.
    fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 3);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some(),
        "the second quantum's collect carries the first void"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the second Auditing refusal re-arms"
    );
    assert_eq!(fixture.machine.running_rearms_for_test(), 2);
    assert!(
        !fixture.h3_pending(),
        "the second re-arm took the second quantum's untaken H3 slot"
    );
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the second abandon cancelled its unapplied publication"
    );
    // The refused audit took nothing: the first void is still pending
    // when the recovery's void applies, so the guard keeps it and
    // drops the second failure record.
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_some(),
        "the refused audit leaves the first void pending"
    );
    assert_eq!(
        fixture
            .all_gap_subjects()
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        2,
        "one staged gap per abandoned quantum"
    );
    fixture.assert_recovers("after back-to-back auditing re-arms", 4);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the recovery's audit frame delivered the carried void"
    );
    assert_eq!(
        fixture.api_returns_total(),
        baseline_returns + 3,
        "S1 joins every call including both abandoned quanta"
    );
    assert_eq!(
        fixture.reduced_for(0) - reduced
            + (fixture.disposed_total() - disposed_prime)
            + (fixture.direct_fallback_total() - direct_prime),
        fixture.api_returns_total() - baseline_returns,
        "reduced, disposed and not-attributed calls cover every call across both re-arms"
    );
    let unknown_after = fixture.unknown_terminals();
    assert_eq!(
        (
            unknown_after[1] - unknown_before[1],
            unknown_after[2] - unknown_before[2],
            unknown_after[3] - unknown_before[3],
        ),
        (0, 0, 0),
        "the re-arms invent no failed, cancelled or unknown outcomes"
    );
    // The recovery published: identical staged gaps collapse into one
    // published row each, with repeats counting both occurrences.
    let repeats_for = |subject: &str| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats().iter())
            .filter(|(gap, _)| gap.subject == subject)
            .map(|(_, repeats)| *repeats)
            .sum::<u64>()
    };
    assert_eq!(
        repeats_for(QUANTUM_ABANDONED),
        2,
        "the publish discloses both abandoned quanta"
    );
    assert_eq!(
        repeats_for("Joint key operations unavailable; retained S1"),
        2,
        "both voids applied, one per follow-up collect"
    );
}

/// Bound twin across both steps: Audited and Auditing re-arms spend
/// one shared rate window; past it an Auditing refusal keeps the
/// latch with its raw quantum and H3 slot held.
#[test]
fn joint_machine_auditing_and_audited_rearms_share_the_bound() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .machine
        .set_rearm_clock_for_test(Some(POSED_REARM_START));
    for round in 0..limit {
        if round % 2 == 0 {
            fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 2 + round as u64);
        } else {
            fixture.refuse_at_audited(2 + round as u64);
        }
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "re-arm {round} is inside the shared bound"
        );
    }
    assert_eq!(fixture.machine.running_rearms_for_test(), limit);
    fixture.refuse_at_auditing_with(SemanticRefusal::Unavailable, 2 + limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "the shared bound holds at the audit step"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent)
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert!(fixture.h3_pending(), "the H3 slot stays for the hold");
    assert_eq!(
        fixture
            .all_gap_subjects()
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        limit as usize,
        "one named gap per re-arm inside the bound"
    );
}

/// Equivalence twin: a re-arm at the audit step leaves every per-call
/// count exactly where an Audited re-arm of the same unapplied quantum
/// leaves it, after the latch, the re-arm and the recovery publish.
/// Taking the untaken H3 slot and dropping the unaudited quantum adds
/// no loss, drop or double count over the reviewed Audited path.
#[test]
fn joint_machine_auditing_rearm_accounts_like_an_audited_rearm() {
    let run = |phase: &str| {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        let pid = std::process::id();
        fixture.scene.push(pid, 0, "C_SignInit", 2);
        fixture.scene.push(pid, 0, "C_SignUpdate", 3);
        fixture.scene.push(pid, 0, "C_SignFinal", 4);
        fixture.reach_phase(phase);
        fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
        assert_eq!(fixture.service(1024), Err(SemanticRefusal::Unavailable));
        assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, phase);
        let latched = fixture.call_accounting();
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "{phase} re-arms"
        );
        assert!(!fixture.h3_pending(), "{phase} leaves no untaken H3 slot");
        let rearmed = fixture.call_accounting();
        fixture.assert_recovers(phase, 5);
        (latched, rearmed, fixture.call_accounting())
    };
    let audited = run("Audited");
    let auditing = run("Auditing");
    assert_eq!(
        auditing, audited,
        "the audit-step re-arm accounts every call like the Audited re-arm"
    );
    let (_, _, (api, reduced, disposed, _, staged, direct, _)) = auditing;
    assert_eq!(staged, 0, "nothing stays staged");
    assert_eq!(
        api,
        reduced + disposed + direct,
        "every S1 return is reduced, disposed or counted not attributed"
    );
}

/// Healthy twin: no refusal, nothing latched, nothing to re-arm.
#[test]
fn joint_machine_healthy_quantum_needs_no_rearm() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.published_labeled("healthy", None);
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert_eq!(fixture.rearm("semantic_unavailable"), None);
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        None,
        "a healthy run attempts no re-arm, so nothing is recorded"
    );
    assert!(
        !fixture
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED
                || seen == "unfinished joint publication abandoned"),
        "a healthy run names no abandoned quantum"
    );
}

/// Permanent twin: a refusal whose phase the abandon cannot dispose in
/// full (the attempted preparation) keeps the latch; the driver holds
/// the lane and names the stop as before.
#[test]
fn joint_machine_preparation_refusal_keeps_the_latch() {
    let mut fixture = MachineScene::new(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 1);
    fixture.native.fail_after_preparation = true;
    fixture.machine.begin_commit(true).unwrap();
    let mut failed = false;
    for _ in 0..128 {
        if fixture.service(1).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the attempted preparation latches");
    assert_eq!(fixture.rearm("semantic_unavailable"), None);
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::WrongPhase),
        "the stop names the phase the abandon cannot dispose"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
    assert!(fixture.machine.begin_commit(false).is_err());
    assert!(
        !fixture
            .all_gap_subjects()
            .iter()
            .any(|seen| seen == QUANTUM_ABANDONED),
        "no re-arm is named"
    );
}

/// Kill-chain twin (round 4): the live verify5m3 lane stopped here —
/// a reseed armed into a stuck session, its quantum's staging
/// refused, and the re-arm gave up with WrongPhase, holding the
/// lane for the rest of the run. Staging now re-arms like the audit
/// step: the refused quantum abandons through the same counted
/// paths (the prepared batch drains S1, any staged calls dispose
/// as named loss, the stuck session's history voids for the next
/// collect), and the next quantum publishes. No lane stop.
#[test]
fn joint_machine_staging_refusal_rearms_and_next_quantum_publishes() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 2);
    fixture.reach_phase("Staging");
    // Stage the batch's entry first, so the latch hits mid-Staging
    // (mutations staged, unpublished) rather than at entry zero.
    // Feed queues stay empty until publish by design; the affected
    // work here is the prepared batch the re-arm drains S1.
    for _ in 0..64 {
        let (_, stage, _, _) = fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_staging_progress(&fixture.scene.real.lane)
            .expect("the prepared batch stages entry by entry");
        if stage >= 1 {
            break;
        }
        fixture.service(1).expect("staging advances entry by entry");
    }
    // The posed ForeignCapture refuses the next admission with the
    // adapter untouched, so resync stays possible for the re-arm.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .pose_prepared_batch_domain_for_test(crate::attach::capture::NativeDomainId::mint());
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed domain mismatch latches at Staging"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Staging");
    let latched = fixture.call_accounting();
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "Staging re-arms past the refused quantum instead of stopping the lane"
    );
    assert!(!fixture.h3_pending(), "Staging leaves no untaken H3 slot");
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        None,
        "the re-arm succeeds, so nothing is recorded"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        1,
        "the Staging continuation counts against the shared bound"
    );
    let rearmed = fixture.call_accounting();
    assert_eq!(rearmed.4, 0, "nothing stays staged after the re-arm");
    fixture.assert_recovers("staging", 5);
    let (api, reduced, disposed, _, staged, direct, _) = fixture.call_accounting();
    assert_eq!(staged, 0, "nothing stays staged");
    assert_eq!(
        api,
        reduced + disposed + direct,
        "every S1 return is reduced, disposed or counted not attributed"
    );
    let _ = latched;
}

/// Disclosure twin for the Staging re-arm: the counted gap names
/// the staging sub-exit that refused (not just the abandon), so a
/// soak can confirm or redirect the Staging hypothesis from events
/// alone; the latch clears exactly like an audit-step re-arm.
#[test]
fn joint_machine_staging_rearm_names_staging_cause_in_its_gap() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_phase("Staging");
    fixture
        .scene
        .real
        .scene
        .coordinator
        .pose_prepared_batch_domain_for_test(crate::attach::capture::NativeDomainId::mint());
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed domain mismatch latches at Staging"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Staging");
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "Staging re-arms past the refused quantum"
    );
    let abandoned: Vec<String> = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == QUANTUM_ABANDONED)
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        abandoned.len(),
        1,
        "one counted gap names the abandoned quantum"
    );
    assert!(
        abandoned[0].contains("stage_next:ForeignCapture@"),
        "the gap names the staging sub-exit that refused: {}",
        abandoned[0]
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the re-arm clears the latch"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        None,
        "the re-arm succeeds, so nothing is recorded"
    );
}

/// Early-refusal twin (round 4, wall fix): the live acc20m1 lane
/// filled its 4,096 witness slots with installed-then-refused
/// reseeds and stopped on provider storage at 450 s. A reseed
/// birth in an unhealthy window now refuses BEFORE install: no
/// grant, no witness, the same named gap, S1Only kept. Drives the
/// association directly (a machine-driven rebirth needs a live
/// router retry, which shell-lane fixtures never arm): one
/// prepared birth for a posed void-ended feed in a tripped window.
/// The consume closure panics if reached: the refusal lands
/// before native consume.
#[test]
fn joint_machine_unhealthy_reseed_refuses_before_install() {
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let input = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("one prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let proof = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("one prepared batch")
        .claims()
        .next()
        .expect("one prepared claim")
        .1
        .expect("the claim proves");
    let receipt = crate::semantics_objects::journal::BootstrapReceipt::scripted(
        proof,
        crate::semantics_objects::journal::BirthKind::AttachObserved,
        0,
        0,
    );
    let key = input.instance_key_for_test();
    let (_, _, _, caller) = input.journal_binding();
    let coordinator = &mut scene.real.scene.coordinator;
    assert!(
        coordinator
            .registry_mut()
            .install_joint_receipt(key.clone(), receipt),
        "the first birth installs for the new key"
    );
    let note = || {
        crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
            key.clone(),
            caller,
        )
    };
    coordinator.registry_mut().note_instance(note());
    coordinator.registry_mut().publish();
    coordinator
        .registry_mut()
        .pose_void_ended_feed_for_test(&key, 1);
    coordinator.registry_mut().pose_session_unhealthy_for_test();
    // Re-register unstaged, like the current quantum's collection:
    // the plan matches staged registrations.
    coordinator.registry_mut().note_instance(note());
    let installed_before = coordinator.joint_births_installed();
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_candidate: crate::semantic_capture::H0BirthCandidate,
             _absence: Option<crate::semantic_capture::CommittedAbsenceBirth>,
             _input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
             _binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
             _proof: &crate::semantics_objects::journal::JournalDomainProof,
             _adapter: &crate::semantics_objects::journal::JournalAdapter|
             -> Result<
                crate::semantic_capture::RetainedBirthWitness,
                crate::attach::BirthObservationRefusal,
            > {
                panic!("pre-install refusal must not reach native consume")
            },
        )
        .expect("the prepared batch associates");
    assert_eq!(
        disposition.installed, 0,
        "the unhealthy rebirth installs nothing"
    );
    assert_eq!(
        scene.real.scene.coordinator.joint_births_installed(),
        installed_before,
        "no witness is retained for the refused rebirth"
    );
    let registry = scene.real.scene.coordinator.registry();
    let gaps: Vec<(String, String)> = registry
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .chain(registry.staged_scope_gaps_for_test())
        .collect();
    assert!(
        gaps.iter().any(|(subject, reason)| {
            subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                && reason == "joint_birth_reseed_session_unhealthy"
        }),
        "the refused rebirth names the unhealthy session"
    );
    let modes: Vec<_> = registry
        .instance_semantic_edges()
        .map(|record| record.feed.mode())
        .collect();
    assert!(
        modes
            .iter()
            .all(|mode| *mode == crate::semantics_key_use::FeedMode::S1Only),
        "the voided feed stays S1Only: {modes:?}"
    );
}

/// Trip twin: the running no-progress wedge latches, then re-arms past
/// the stuck frame (owner partial-not-stop): the trip records its cause
/// for the re-arm's counted gaps, and the re-arm clears the latch.
#[test]
fn joint_machine_running_no_progress_trip_rearms_past_the_latch() {
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_phase("Audited");
    fixture.machine.pose_no_progress_poll_for_test(true);
    assert!(fixture.service(1024).is_ok(), "the posed stall pends");
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    assert_eq!(fixture.service(1024), Err(SemanticRefusal::Unavailable));
    assert!(fixture.machine.audit_no_progress_trip_for_test().is_some());
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the trip latches the running disposition"
    );
    fixture.machine.pose_no_progress_poll_for_test(false);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the trip re-arms past the stuck frame"
    );
    assert_eq!(
        fixture.machine.audit_no_progress_trip_for_test(),
        None,
        "the re-arm clears the standing trip"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the re-arm clears the latch"
    );
}

/// Bound twin: re-arms are rate-bounded; past the bound the latch
/// stands and the hold names the stop.
#[test]
fn joint_machine_running_rearms_are_bounded() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .machine
        .set_rearm_clock_for_test(Some(POSED_REARM_START));
    for round in 0..limit {
        fixture.refuse_at_audited(2 + round as u64);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "re-arm {round} is inside the bound"
        );
    }
    fixture.refuse_at_audited(2 + limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "the bound holds"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "a refused re-arm leaves the publication for the hold's own abandon"
    );
    // The exhausted stop names its inputs: the latched phase and the
    // spent re-arm count.
    assert_eq!(
        fixture.machine.latched_phase_label(),
        Some("Audited"),
        "the exhausted stop names its phase"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        limit,
        "the exhausted stop names its spent count"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent),
        "the exhausted stop names the spent bound"
    );
}
