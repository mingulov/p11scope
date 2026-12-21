
/// N3: object retirement closes the live association at invalidation
/// time: the committed row shows no active association and one lost
/// join immediately — never a still-active row awaiting its S1
/// terminal — and the eventual terminal routes once to unknown-key
/// without double-closing.
#[test]
fn key_operation_retirement_closes_association_before_terminal() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let key = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt")
        .key;
    keyuse.retire_object(key);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the live association publishes");
    assert_eq!(
        (row.active, row.key_join_lost),
        (0, 1),
        "retirement ends key authority immediately"
    );
    // The eventual S1 terminal routes once to unknown-key; the
    // proved bucket never double-closes.
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("history stands");
    assert_eq!((row.started, row.completed, row.key_join_lost), (1, 0, 1));
    let terminal = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the S1 terminal routes once to unknown-key");
    assert_eq!(terminal.completed, 1);
}

/// N3: the success path retires before it replays: a session close
/// whose seal ends the session retires the open key association
/// first, so the close's own S1 terminal cannot complete a binding
/// the same seal just unproved.
#[test]
fn key_operation_success_path_retires_before_replay() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CloseSession", CkRv::OK.0, 0, 0),
    );
    assert_eq!(joint.started(), 1);
    assert_eq!(joint.cancelled(), 1, "the close cancels the live machine");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the association publishes");
    assert_eq!(
        (row.completed, row.cancelled, row.failed, row.unknown),
        (0, 0, 0, 0),
        "no proved outcome past retirement"
    );
    assert_eq!(row.key_join_lost, 1);
    let terminal = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the close terminal routes once to unknown-key");
    assert_eq!(terminal.cancelled, 1);
}

/// C2: a seal binds its EXACT staged call and consumes the claim
/// once. Re-applying the same single-call seal refuses (Held) even
/// when another same-function call stages; foreign, delayed,
/// reordered and differently-shaped applications refuse without
/// replaying or consuming anything.
#[test]
fn key_operation_seal_binds_exact_call_once() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    // Repeated seal: the same seal applied to a second same-function
    // staged call refuses — the first replay consumed the claim.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let shaped = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    prepare_call(&mut scene, &mut staging, &shaped);
    let seal = scene.seal().expect("init quantum seals");
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    let staged_before = joint.started();
    prepare_call(&mut scene, &mut staging, &shaped);
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(
        outcome,
        SealApplyOutcome::Held,
        "a consumed seal never replays"
    );
    assert_eq!(joint.started(), staged_before, "nothing replays on refusal");
    assert_eq!(staging.correlation_refusals(), 1);

    // Foreign session: the staged head and the sealed call name
    // different sessions — refusal leaves staging intact.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let foreign_staged = ShapedS1 {
        session: Some(SESSION + 100),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    attest_and_stage(&mut scene, &mut staging, &foreign_staged);
    let foreign_sealed = ShapedS1 {
        session: Some(SESSION + 200),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    attest_and_ingest(&mut scene, &foreign_sealed);
    let seal = scene.seal().expect("foreign quantum seals");
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(
        outcome,
        SealApplyOutcome::Held,
        "foreign seals never replay"
    );
    assert_eq!(staging.staged_len(), 1, "the head stays staged");
    assert_eq!(joint.started(), 0);

    // Differently-shaped mechanism: VALUE staged, NULL sealed.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let shaped_value = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    attest_and_stage(&mut scene, &mut staging, &shaped_value);
    let shaped_null = ShapedS1 {
        mechanism: 0,
        capture: capture::MECHANISM_NULL | capture::OUTPUT_NON_NULL,
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    attest_and_ingest(&mut scene, &shaped_null);
    let seal = scene.seal().expect("reshaped quantum seals");
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(
        outcome,
        SealApplyOutcome::Held,
        "reshaped seals never replay"
    );
    assert_eq!(staging.staged_len(), 1);

    // Delayed/reordered: the seal names the second staged call while
    // the head is a different call — refusal, no skip-ahead.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let first = ShapedS1 {
        session: Some(SESSION + 300),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let second = ShapedS1 {
        session: Some(SESSION + 400),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    attest_and_stage(&mut scene, &mut staging, &first);
    attest_and_stage(&mut scene, &mut staging, &second);
    attest_and_ingest(&mut scene, &second);
    let seal = scene.seal().expect("reordered quantum seals");
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::Held, "seals never skip the head");
    assert_eq!(staging.staged_len(), 2);
}

/// identically through S1Only-direct and Joint replay; S2/S3
/// close/destroy/session scope appears only in Joint; fallback
/// preserves S1 without inventing object facts.
#[test]
fn key_operation_s1_matrix_through_both_feeds() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    use crate::semantics_objects::Lifetime;

    const CKF_SIGN: u64 = 0x0000_0800;
    let matrix = vec![
        ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0),
        ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        ShapedS1::shaped(
            "C_SignInit",
            CkRv::OPERATION_ACTIVE.0,
            RSA_PKCS,
            init_capture(),
        ),
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::BUFFER_TOO_SMALL.0, 0, op_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, query_capture()),
        ShapedS1::shaped("C_SignUpdate", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_SignUpdate", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_SignUpdate", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_SignFinal", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1 {
            flags: CKF_SIGN,
            ..ShapedS1::shaped("C_SessionCancel", CkRv::OK.0, 0, 0)
        },
        ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0),
        ShapedS1::shaped("C_CloseSession", CkRv::OK.0, 0, 0),
    ];

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    for call in &matrix {
        let (facts, _) = prepare_call(&mut scene, &mut staging, call);
        let success = scene.seal().expect("matrix quantum seals");
        assert_eq!(success.prefix.settled().len(), 1, "{}", call.name);
        let (outcome, refused) = staging.apply_seal(
            &success,
            &scene.model,
            scene.adapter.ledger_mut(),
            &mut joint,
            &mut keyuse,
            instance,
            &mut joint_sink,
            None,
        );
        assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
        assert_eq!(refused, 0);
        let origin = EffectOrigin::from(&facts);
        direct.observe_with_effects(&facts, &origin, &mut direct_sink);
        assert_eq!(strip_receipts(&joint_sink), direct_sink, "{}", call.name);
        assert_s1_equal(&joint, &direct);
    }
    assert_eq!(joint.calls(), 17);
    assert_eq!(
        (joint.started(), joint.completed(), joint.cancelled()),
        (3, 2, 1)
    );
    assert_eq!(
        (joint.failed(), joint.unknown(), joint.orphans()),
        (0, 0, 0)
    );

    // S2/S3 scope belongs to Joint: the model proves the destroy and
    // the session; the S1Only twin is a bare reducer (no objects).
    let projection = scene.model.project();
    assert_eq!(projection.objects.len(), 1);
    assert_eq!(projection.objects[0].lifetime, Lifetime::Destroyed);
    assert!(!projection.sessions.is_empty(), "Joint proves the session");

    // Fallback preserves S1 without inventing object facts: the
    // model snapshot is identical across the fallback replay.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    for call in matrix.iter().take(2) {
        let (facts, _) = prepare_call(&mut scene, &mut staging, call);
        let success = scene.seal().expect("grounding quantum seals");
        let (outcome, _) = staging.apply_seal(
            &success,
            &scene.model,
            scene.adapter.ledger_mut(),
            &mut joint,
            &mut keyuse,
            instance,
            &mut joint_sink,
            None,
        );
        assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
        let origin = EffectOrigin::from(&facts);
        direct.observe_with_effects(&facts, &origin, &mut direct_sink);
    }
    let before = scene.model.project();
    assert_eq!(before.objects.len(), 1, "grounding created the key");
    let mut staged_facts = Vec::new();
    for call in matrix.iter().skip(2).take(3) {
        staged_facts.push(attest_and_stage(&mut scene, &mut staging, call).0);
    }
    scene.install_closure();
    // Own established domain, deliberately invalid birth cut: a proof
    // refusal scopes fallback here; a foreign request must remain inert.
    let refused_bootstrap = BootstrapReceipt::scripted(
        scene.proof,
        BirthKind::ExecMarker,
        u64::MAX,
        scene.fixture.attachment().generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.consumed_through_for_test()),
        scene.fixture.attachment().generation(),
    );
    let fresh = SessionBirthEvidence::scripted_for_receipt(&refused_bootstrap);
    let cell = SteadyFaultCell(7);
    let mut births = ScriptedBirthSource::once(fresh);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &refused_bootstrap,
            frontier,
            &mut births,
            &cell,
        )
        .expect_err("own birth proof mismatches");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut joint_sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 3 });
    for facts in &staged_facts {
        let origin = EffectOrigin::from(facts);
        direct.observe_with_effects(facts, &origin, &mut direct_sink);
    }
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_s1_equal(&joint, &direct);
    assert_eq!(
        scene.model.project(),
        before,
        "fallback invents no object facts"
    );
}

// ==================== Message units: contexts, never signatures ====================

/// Drive one Joint quantum plus the S1Only-direct twin: the twin
/// reduces the same proved payload, and effects (sans receipts)
/// plus S1 counters agree after every call.
#[allow(clippy::too_many_arguments)] // One explicit quantum per axis: scene, staging, both reducers, both sinks, call.
fn drive_message_quantum(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    joint: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    joint_sink: &mut Vec<OperationEffect>,
    direct: &mut EdgeSemantics,
    direct_sink: &mut Vec<OperationEffect>,
    call: &ShapedS1,
) -> (SemanticCall, u64) {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let (facts, position) = prepare_call(scene, staging, call);
    let success = scene.seal().expect("message quantum seals");
    assert_eq!(success.prefix.settled().len(), 1, "{}", call.name);
    let (outcome, refused) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        joint,
        keyuse,
        instance,
        joint_sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
    assert_eq!(refused, 0, "{}", call.name);
    let origin = EffectOrigin::from(&facts);
    direct.observe_with_effects(&facts, &origin, direct_sink);
    assert_eq!(strip_receipts(joint_sink), *direct_sink, "{}", call.name);
    assert_s1_equal(joint, direct);
    (facts, position)
}

/// Ground one labelled RSA key: create plus the Class/KeyType/
/// ModulusBits GET the role tests pin to `rsa_2048`.
fn drive_message_grounding(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    joint: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    joint_sink: &mut Vec<OperationEffect>,
    direct: &mut EdgeSemantics,
    direct_sink: &mut Vec<OperationEffect>,
) {
    let create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    drive_message_quantum(
        scene,
        staging,
        joint,
        keyuse,
        joint_sink,
        direct,
        direct_sink,
        &create,
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_message_quantum(
        scene,
        staging,
        joint,
        keyuse,
        joint_sink,
        direct,
        direct_sink,
        &get,
    );
}

/// Message units: one init/update/final lifetime is ONE message
/// context, however many per-message calls it carries. Five updates
/// retain the context without effects; the final completes exactly
/// one context; the proved row counts `message_contexts`, never
/// signatures — through seal, reducer and projection.
#[test]
fn key_operation_message_context_counts_contexts_not_signatures() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    drive_message_grounding(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
    );
    let init = ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &init,
    );
    // Non-vacuous: the context bound the labelled key as its
    // operation key.
    let (id, category, _, _) = started(joint_sink.last().expect("init starts the context"));
    assert_eq!(category, "message_sign");
    let receipt = match joint_sink.last() {
        Some(OperationEffect::Started {
            key_receipt: Some(receipt),
            ..
        }) => *receipt,
        other => panic!("init binds a receipt, got {other:?}"),
    };
    assert_eq!(receipt.role, KeyRole::OperationKey);
    assert_eq!(
        receipt.label,
        Some(crate::semantics_objects::KeyLabel::Rsa { modulus_bits: 2048 })
    );

    // Five per-message updates retain the one context: no new effects.
    // (The Joint attestation fixture admits only the `C_SignMessage`
    // spelling; the Begin/Next spellings share its RETAIN_ALWAYS
    // descriptor arm and pin at the S1Only-direct seam below.)
    for name in [
        "C_SignMessage",
        "C_SignMessage",
        "C_SignMessage",
        "C_SignMessage",
        "C_SignMessage",
    ] {
        let update = ShapedS1::shaped(name, CkRv::OK.0, 0, op_capture());
        let before = joint_sink.len();
        drive_message_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut joint_sink,
            &mut direct,
            &mut direct_sink,
            &update,
        );
        assert_eq!(joint_sink.len(), before, "{name} retains the context");
    }
    assert_eq!(
        joint.active_summary(),
        vec![("message_sign".to_string(), OpState::InProgress, 1)]
    );
    assert_eq!(
        (joint.started(), joint.completed(), joint.orphans()),
        (1, 0, 0)
    );

    // Mid-flow link: one open context, unit `message_contexts`.
    let mid = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!((mid.status, mid.reason), (ObsStatus::Populated, "none"));
    let row = mid
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("one open proved context");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!((row.started, row.completed, row.active), (1, 0, 1));
    assert!(
        mid.unknown_key_operations
            .iter()
            .all(|row| row.category != "message_sign"),
        "the bound context rows proved, never unknown: {:?}",
        mid.unknown_key_operations
    );

    // The final completes exactly one context — not five signatures.
    let terminal = ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &terminal,
    );
    let (end_id, category, outcome, _) = ended(joint_sink.last().expect("final ends the context"));
    assert_eq!(
        (end_id, category, outcome),
        (id, "message_sign", OperationOutcome::Completed)
    );
    assert!(
        joint_sink
            .iter()
            .all(|effect| !matches!(effect, OperationEffect::DirectCompleted { .. })),
        "message flows never complete direct"
    );
    assert_eq!((joint.started(), joint.completed()), (1, 1));

    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    assert_eq!(committed.revision, 2);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("the completed proved context");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!(
        (
            row.started,
            row.completed,
            row.failed,
            row.cancelled,
            row.active
        ),
        (1, 1, 0, 0, 0),
        "one context completed, however many messages it carried"
    );
    assert_eq!((row.role, row.metadata_at_use), ("key", "rsa_2048"));
    assert_eq!(committed.budgets.key_occupied, 1);
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no unknown rows: {:?}",
        committed.unknown_key_operations
    );
}

/// Message units: a failed final retains the context without a
/// terminal — the attempt invents no keys and moves no rows — and
/// the retained context still completes exactly once.
#[test]
fn key_operation_message_failed_final_retains_context_without_terminal() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    drive_message_grounding(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
    );
    let init = ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &init,
    );
    let (id, _, _, _) = started(joint_sink.last().expect("init starts the context"));

    let failed = ShapedS1::shaped(
        "C_MessageSignFinal",
        CkRv::FUNCTION_FAILED.0,
        0,
        op_capture(),
    );
    let before = joint_sink.len();
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &failed,
    );
    assert_eq!(joint_sink.len(), before, "a failed final emits no terminal");
    assert_eq!(
        (
            joint.started(),
            joint.completed(),
            joint.failed(),
            joint.unknown()
        ),
        (1, 0, 0, 0)
    );
    assert!(joint.has_live_operations());
    assert_eq!(
        joint.active_summary(),
        vec![("message_sign".to_string(), OpState::InProgress, 1)]
    );
    // The failed terminal attempt invents no keys and moves no rows.
    let mid = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(keyuse.aggregates().len(), 1);
    let row = mid
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("the retained proved context");
    assert_eq!(
        (row.started, row.completed, row.failed, row.active),
        (1, 0, 0, 1)
    );
    assert!(
        mid.unknown_key_operations.is_empty(),
        "no unknown rows: {:?}",
        mid.unknown_key_operations
    );

    // The retained context still completes exactly once.
    let terminal = ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &terminal,
    );
    let (end_id, category, outcome, _) = ended(joint_sink.last().expect("final ends the context"));
    assert_eq!(
        (end_id, category, outcome),
        (id, "message_sign", OperationOutcome::Completed)
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("the completed proved context");
    assert_eq!(
        (row.completed, row.failed, row.active),
        (1, 0, 0),
        "the failed attempt left no failed terminal behind"
    );
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no unknown rows: {:?}",
        committed.unknown_key_operations
    );
}
