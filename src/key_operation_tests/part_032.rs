
/// A voided feed reseeds onto a fresh incarnation's domain too: the new
/// receipt names a strictly newer incarnation of the same binding
/// with a strictly newer cut at/above the fence, starting a new Joint
/// segment while the closed segment stays counted. A sibling
/// instance's proof, another image, a cut at/below the old cut, or
/// below the fence refuses (never the wrong key, never voided
/// history).
#[test]
fn key_operation_reseed_onto_new_domain_incarnation() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    assert_eq!(bootstrap.birth_cut(), 0);
    let generation = bootstrap.closure_generation();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Doom the tracked key through a real void: a staged abandonment
    // with corroborated negative evidence, then the moved seal-time
    // fault cell voids and the real failure delivers to the feed. The
    // doom groundwork uses its own thread, outside the scene's paired
    // call sequences.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    assert_eq!(
        scene.ingest(&outer),
        JournalDisposition::BeginAdmitted,
        "doom groundwork stages"
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    assert!(fence > 1, "the fence advances past the old cut");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut edge,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    // The same binding mints a fresh incarnation (the doomed key never
    // rebinds), which births at the fence.
    let admitted = scene.fixture.admit_function("C_CreateObject");
    let incarnation = scene
        .adapter
        .attest_key(&admitted)
        .expect("a dead fenced binding rebinds");
    assert_ne!(
        incarnation, scene.proof,
        "re-entry mints a fresh incarnation, never the doomed key"
    );
    let grant =
        SessionBirthGrant::scripted(incarnation, BirthKind::AbsenceAppearance, fence, generation);
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    assert_ne!(
        fresh.domain(),
        bootstrap.domain(),
        "the incarnation tracks its own domain"
    );
    // Guards first (all refuse without mutating): a sibling instance's
    // proof, another image, a cut at the old cut, and a cut below the
    // fence.
    let mut other = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE,
        exec_id: EXEC,
    });
    let sibling = scene
        .adapter
        .attest_key(&other.admit_function("C_CreateObject"))
        .expect("a sibling binds beside the dead key");
    let mut foreign_fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    });
    let foreign = scene
        .adapter
        .attest_key(&foreign_fixture.admit_function("C_CreateObject"))
        .expect("foreign image binds its own key");
    for (proof, cut, why) in [
        (sibling, fence, "a sibling instance never reseeds this feed"),
        (foreign, fence, "another image never reseeds this feed"),
        (incarnation, 0u64, "a cut at the old cut is no progress"),
        (
            incarnation,
            fence - 1,
            "a cut below the fence would certify voided history",
        ),
    ] {
        let receipt = BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, cut, generation);
        assert!(!staging.reselect_joint(&receipt), "{why}");
    }
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(
        staging.reselect_joint(&fresh),
        "a fresh incarnation at the fence reseeds"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(staging.selected_receipt(), Some(&fresh));
    assert!(!staging.degraded_loss());
    assert!(!staging.fell_back());
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    assert_eq!(staging.staged_len(), 1, "new calls stage Joint again");
}

/// A superseding fresh incarnation still reseeds a tainted fallback:
/// the new proof names a fresh domain that can audit, so the
/// proof-destroyed gate (same proof only) does not apply.
#[test]
fn key_operation_reseed_superseding_incarnation_bypasses_tainted_fallback() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let generation = bootstrap.closure_generation();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let mut failure = scene.adapter.scripted_failure(
        JournalGap::DomainTainted,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut edge,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "a tainted seal falls back: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    // The same binding mints a fresh incarnation through real doom
    // groundwork (independent of the feed's taint), which births at
    // the fault fence above the taint fence.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    assert_eq!(
        scene.ingest(&outer),
        JournalDisposition::BeginAdmitted,
        "doom groundwork stages"
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    assert!(fence > 1, "the fence advances past the taint fence");
    let admitted = scene.fixture.admit_function("C_CreateObject");
    let incarnation = scene
        .adapter
        .attest_key(&admitted)
        .expect("a dead fenced binding rebinds");
    let grant =
        SessionBirthGrant::scripted(incarnation, BirthKind::AbsenceAppearance, fence, generation);
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    assert!(
        staging.reselect_joint(&fresh),
        "a fresh incarnation reseeds past a tainted fallback"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(staging.selected_receipt(), Some(&fresh));
}

/// Joint re-entry never confuses voided rows with fresh proof: after
/// a void fences the tracked history and re-presented voided bytes
/// taint the image, a fresh birth at the fence lifts the quarantine
/// and a new segment tracks again. Calls in-flight across the void
/// stay unknown (never attributed); the pre-void rows freeze with
/// their loss counted; post-void use re-proves onto fresh rows — an
/// old handle re-binds its own fresh row, never a new key's row and
/// never by reopening its voided row.
#[test]
fn key_operation_reentry_old_handles_stay_unknown() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_objects::journal::JournalContradiction;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const NEW_KEY: u64 = 0xB2B2_B2B2_B2B2_B2B2;
    const OLD_SESSION: u64 = 7;
    const NEW_SESSION: u64 = 8;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    // Healthy: the old session opens on first use, creates and learns
    // the old key, and signs attributed.
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        input0: Some((OLD_KEY, 1)),
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let old_row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the healthy sign attributes");
    assert_eq!(old_row.completed, 1);
    let old_object = old_row.object;
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no unknown rows while healthy: {:?}",
        committed.unknown_key_operations
    );

    // A second old-handle sign stages across the void (its proof is
    // voided with it), plus one more call whose exact BEGIN bytes the
    // post-void re-presentation below reuses.
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    let (_, init_position) = attest_and_stage(&mut scene, &mut staging, &init);
    ingest_call(&mut scene, &init, init_position);
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    let (_, sign_position) = attest_and_stage(&mut scene, &mut staging, &sign);
    ingest_call(&mut scene, &sign, sign_position);
    let pending = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    let (_, position) = attest_and_stage(&mut scene, &mut staging, &pending);
    let wiped_begin = scene
        .paired_begins
        .get(&position)
        .cloned()
        .expect("the staged call pairs its BEGIN");
    ingest_call(&mut scene, &pending, position);

    // The void: the seal-time fault cell moved (native fault twin).
    // Its real failure delivers to the feed, which ends fenced.
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);

    // Re-presented voided history contradicts the retained floors and
    // taints the image through the production path.
    assert_eq!(
        scene.ingest(&wiped_begin),
        JournalDisposition::Contradiction(JournalContradiction::SequenceRegression),
        "re-presented voided history contradicts"
    );

    // A fresh birth at the fence lifts the quarantine and reseeds.
    let grant = SessionBirthGrant::scripted(
        scene.proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fenced taint lifts");
    assert!(staging.reselect_joint(&fresh), "the fresh birth reseeds");

    // The new session opens on first use, re-learns the key table (a
    // new creation plus fresh attribute reads) and signs attributed,
    // driven under the fresh receipt at the post-void epoch.
    let drive_reentered = |scene: &mut JointScene,
                           staging: &mut JointStaging,
                           joint: &mut EdgeSemantics,
                           keyuse: &mut KeyUseReducer,
                           sink: &mut Vec<OperationEffect>,
                           call: &ShapedS1,
                           receipt: &BootstrapReceipt| {
        prepare_call(scene, staging, call);
        scene.install_closure();
        let frontier = scene.adapter.consumed_frontier();
        let audit = JournalAuditReceipt::scripted(
            8,
            8,
            None,
            0,
            H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
            scene.fixture.attachment().generation(),
        );
        let evidence = SessionBirthEvidence::scripted_for_receipt(receipt);
        let cell = SteadyFaultCell(8);
        let mut births = ScriptedBirthSource::once(evidence);
        let success = scene
            .adapter
            .seal(
                &mut scene.model,
                &audit,
                receipt,
                frontier,
                &mut births,
                &cell,
            )
            .expect("re-entered seals flow");
        let (outcome, refused) = staging.apply_seal(
            &success,
            &scene.model,
            scene.adapter.ledger_mut(),
            joint,
            keyuse,
            instance,
            sink,
            None,
        );
        assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
        assert_eq!(refused, 0);
    };
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(NEW_SESSION);
    create.result = Some(NEW_KEY);
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
        &fresh,
    );
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        input0: Some((NEW_KEY, 1)),
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.session = Some(NEW_SESSION);
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
        &fresh,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(NEW_SESSION);
    init.input0 = Some((NEW_KEY, 1));
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(NEW_SESSION);
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    // A sign on the pre-void session/key after re-entry: unknown, never
    // attributed to any key.
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    // The voided window stays unknown: the three calls in flight
    // across the void dispose as counted record loss, never attribute
    // and never replay onto a row.
    let unattributed = crate::key_operation_projection::producer::unattributed(&[&staging]);
    assert_eq!(
        unattributed
            .iter()
            .map(|row| (row.reason, row.count))
            .collect::<Vec<_>>(),
        [("record_lost", 3)],
        "the voided window counts its loss"
    );
    assert!(
        committed.unknown_key_operations.is_empty(),
        "disposed calls replay nowhere: {:?}",
        committed.unknown_key_operations
    );
    let sign_rows: Vec<_> = committed
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(
        sign_rows.iter().map(|row| row.completed).sum::<u64>(),
        3,
        "healthy, re-entered and re-proven signs attribute: {:?}",
        committed.key_operations
    );
    let mut objects: Vec<_> = sign_rows.iter().map(|row| row.object).collect();
    objects.sort_unstable();
    objects.dedup();
    assert_eq!(
        objects.len(),
        3,
        "each sign binds its own row, never another key's: {:?}",
        committed.key_operations
    );
    let frozen = sign_rows
        .iter()
        .find(|row| row.object == old_object)
        .expect("the voided row stands");
    assert_eq!(
        frozen.completed, 1,
        "the voided row freezes with its loss counted"
    );
}

/// Admit + ingest + attest one call in production order (H8 stages
/// before the claim step attests). The standard helpers attest
/// before ingest; quarantine-end needs the staged original present
/// at bind. Staging stays separate: the minting call stages only
/// after its fresh birth reseeds the feed.
fn ingest_and_attest(
    scene: &mut JointScene,
    call: &ShapedS1,
) -> (AdmittedInstanceCall, u64, JournalDomainProof) {
    let admitted = admit_call_input(scene, call);
    let position = admitted.h0_ordinal();
    ingest_call(scene, call, position);
    let proof = scene.adapter.attest_key(&admitted).expect("call attests");
    (admitted, position, proof)
}

/// Stage one admitted call's S1 onto the feed.
fn stage_admitted(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    admitted: &AdmittedInstanceCall,
) {
    let facts = admitted.s1_facts().clone();
    let origin = EffectOrigin::from(&facts);
    let position = admitted.h0_ordinal();
    staging
        .stage(facts, origin, position, scene.adapter.ledger_mut())
        .expect("call stages");
}

/// Seal one staged call under a post-void receipt at the post-void
/// epoch and replay it onto the feed.
#[allow(clippy::too_many_arguments)]
fn seal_reentered(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    joint: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    sink: &mut Vec<OperationEffect>,
    call: &ShapedS1,
    receipt: &BootstrapReceipt,
) {
    scene.install_closure();
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
        scene.fixture.attachment().generation(),
    );
    let evidence = SessionBirthEvidence::scripted_for_receipt(receipt);
    let cell = SteadyFaultCell(8);
    let mut births = ScriptedBirthSource::once(evidence);
    let success = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            receipt,
            frontier,
            &mut births,
            &cell,
        )
        .expect("re-entered seals flow");
    let (outcome, refused) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        joint,
        keyuse,
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3),
        sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
    assert_eq!(refused, 0);
}

/// Quarantine-end end to end: a capable doom plus a void ends the
/// feed, and a post-fence re-find (FindObjects plus attribute
/// reads) mints a fresh incarnation that tracks again. The voided
/// window stays counted loss, the voided row freezes, and the
/// re-proven signs attribute onto fresh rows.
#[test]
fn key_operation_quarantine_end_refind_recovers_after_capable_doom() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const OLD_SESSION: u64 = 7;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    // Healthy: create, learn, sign attributed.
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        input0: Some((OLD_KEY, 1)),
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let old_row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the healthy sign attributes");
    assert_eq!(old_row.completed, 1);
    let old_object = old_row.object;

    // One more sign stages across the void (its proof voids with it).
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    let (_, init_position) = attest_and_stage(&mut scene, &mut staging, &init);
    ingest_call(&mut scene, &init, init_position);

    // Capable doom groundwork on its own thread, then the moved
    // seal-time fault cell voids and dooms.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    assert_eq!(
        scene.ingest(&outer),
        JournalDisposition::BeginAdmitted,
        "doom groundwork stages"
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);

    // Post-fence re-find of the same key: FindObjects plus fresh
    // attribute reads mint a fresh incarnation and reseed.
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, query_capture());
    find.session = Some(OLD_SESSION);
    find.find_handles = Some((vec![OLD_KEY], false));
    let (find_admitted, _, fresh_proof) = ingest_and_attest(&mut scene, &find);
    assert_ne!(
        fresh_proof, scene.proof,
        "the re-find mints a fresh incarnation"
    );
    let grant = SessionBirthGrant::scripted(
        fresh_proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    assert!(staging.reselect_joint(&fresh), "the fresh birth reseeds");
    stage_admitted(&mut scene, &mut staging, &find_admitted);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &find,
        &fresh,
    );
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        input0: Some((OLD_KEY, 1)),
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &get);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
        &fresh,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    prepare_call(&mut scene, &mut staging, &init);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &sign);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let unattributed = crate::key_operation_projection::producer::unattributed(&[&staging]);
    assert_eq!(
        unattributed
            .iter()
            .map(|row| (row.reason, row.count))
            .collect::<Vec<_>>(),
        [("record_lost", 1)],
        "the voided window counts its loss"
    );
    let sign_rows: Vec<_> = committed
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(
        sign_rows.iter().map(|row| row.completed).sum::<u64>(),
        2,
        "healthy and re-proven signs attribute: {:?}",
        committed.key_operations
    );
    let mut objects: Vec<_> = sign_rows.iter().map(|row| row.object).collect();
    objects.sort_unstable();
    objects.dedup();
    assert_eq!(
        objects.len(),
        2,
        "the re-proven sign binds its own fresh row: {:?}",
        committed.key_operations
    );
    let frozen = sign_rows
        .iter()
        .find(|row| row.object == old_object)
        .expect("the voided row stands");
    assert_eq!(frozen.completed, 1, "the voided row freezes");
}
