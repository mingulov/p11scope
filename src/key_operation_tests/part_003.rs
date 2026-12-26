
/// The nested quantum replays through the shared staging tee into
/// the reducer, not past it: the 3-call nested scene (outer keygen
/// with an inner sign-init plus its bare sign, all on one thread)
/// seals once, and each head replays through `replay_staged_head` —
/// the one tee both `apply_seal` and `apply_seal_batch` call, which
/// recomputes `internal` seal evidence from each head's effect span
/// — committing to the `(sign, same_thread_nested)` unknown row plus
/// v9. Forcing `internal=false` in the shared tee fails this test
/// (the terminal would route to `unbound`). Staging FIFO/correlation
/// around the tee is covered by the single-feed tests; the Unresolved
/// matching inside is ticket-qualified, so the whole-seal span here
/// and the frame's per-step spans agree.
#[test]
fn key_operation_same_thread_nested_tee_routes() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V9, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    use crate::semantics_objects::ObjectGap;
    const PUBLIC: u64 = 0xD2D2_D2D2_D2D2_D2D2;
    const PRIVATE: u64 = 0xD3D3_D3D3_D3D3_D3D3;
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();

    // Open the session first (model only, unstaged).
    let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
    open.session = Some(SESSION);
    let admitted = admit_call_input(&mut scene, &open);
    scene.adapter.attest_key(&admitted).expect("open attests");
    ingest_call(&mut scene, &open, admitted.h0_ordinal());
    scene.seal().expect("open quantum seals");

    // Admit the nested triple in H0 admission (END) order with
    // begin-order journal sequences, all on thread 1, retaining each
    // head's S1 facts for the shared-tee replay below.
    let mut pair = ShapedS1::shaped("C_GenerateKeyPair", CkRv::OK.0, 0, 0);
    pair.pair_results = Some((PUBLIC, PRIVATE));
    let mut selftest_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    selftest_init.input0 = Some((PUBLIC, 1));
    let selftest_sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_init, 1, 3);
    scene.adapter.attest_key(&admitted).expect("init attests");
    let (init_facts, init_pos) = (admitted.s1_facts().clone(), admitted.h0_ordinal());
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_sign, 1, 4);
    scene.adapter.attest_key(&admitted).expect("sign attests");
    let (sign_facts, sign_pos) = (admitted.s1_facts().clone(), admitted.h0_ordinal());
    let admitted = admit_call_input_with_sequence(&mut scene, &pair, 1, 2);
    scene.adapter.attest_key(&admitted).expect("pair attests");
    let (pair_facts, pair_pos) = (admitted.s1_facts().clone(), admitted.h0_ordinal());

    // Ingest in wire order, then one seal: the settlement watermark
    // holds every nested end until the outer call completes, so all
    // three settle together.
    ingest_begin_for_position(&mut scene, &pair, pair_pos);
    ingest_begin_for_position(&mut scene, &selftest_init, init_pos);
    ingest_end_for_position(&mut scene, &selftest_init, init_pos);
    ingest_begin_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &pair, pair_pos);
    let sealed = scene.seal().expect("nested quantum seals");
    assert_eq!(
        sealed.prefix.settled().len(),
        3,
        "the nested triple settles together"
    );
    // Replay each head through the shared staging tee in admission
    // order with real seal effects and receipts; the tee recomputes
    // `internal` per head, so the nested init (and only it) rides
    // the internal route. Legacy test heads carry no resource
    // origin, hence `source: None`.
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let settled_for = |name: &str| {
        let fid = crate::kinds::function_id(name).unwrap();
        sealed
            .prefix
            .settled()
            .iter()
            .find(|settled| settled.function == fid)
            .expect("nested call settled")
    };
    let mut refused_total = 0u64;
    for (name, facts, position) in [
        ("C_SignInit", &init_facts, init_pos),
        ("C_Sign", &sign_facts, sign_pos),
        ("C_GenerateKeyPair", &pair_facts, pair_pos),
    ] {
        let settled = settled_for(name);
        let receipts = keyuse.receipts_for_call(&sealed, settled, &scene.model, position);
        let origin = EffectOrigin::from(facts);
        let (replayed, refused) = staging.replay_staged_head(
            &mut joint,
            facts,
            &origin,
            None,
            &receipts,
            &sealed.effects.effects,
            settled,
            &mut keyuse,
            instance,
            &mut sink,
            scene.adapter.ledger_mut(),
            None,
        );
        assert!(replayed, "{name} replays through the shared tee");
        refused_total += refused;
    }
    assert_eq!(refused_total, 0);
    assert_eq!(
        scene.model.project().gap(ObjectGap::SameThreadNested),
        1,
        "the nested self-test names the model gap"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "the nested replay promotes its section to v9"
    );
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| {
            row.category == "sign"
                && row.reason == crate::semantics_key_use::SAME_THREAD_NESTED_REASON
        })
        .expect("the nested terminal names (sign, same_thread_nested)");
    assert_eq!(
        (
            row.completed,
            row.failed,
            row.cancelled,
            row.unknown,
            row.active,
        ),
        (1, 0, 0, 0, 0),
        "the nested terminal counts exactly once"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(rendered["version"], 9);
}

/// R3 task (a): the same-thread nested reason must not overclaim
/// the issuer — a same-thread nested call from an application signal
/// handler or a provider-invoked application callback re-entering
/// PKCS#11 on the same session also nests — so the row/gap name is
/// `same_thread_nested` (what the model proves: same thread, strict
/// nesting, same session), never the issuer. The nested
/// terminal never binds its inner call to a key: it routes to the
/// named unknown row, never a proved row.
#[test]
fn key_operation_same_thread_nested_reason_is_neutral() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{OBSERVATIONS_VERSION_V9, observations_version};
    use crate::keymeta::CompletionEvidence;
    use crate::semantics_edge::EffectOrigin;
    let instance = RegistryInstanceId::from_raw(3);
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    edge.observe_joint_with_resources(
        &c,
        &EffectOrigin::from(&c),
        &[],
        &CompletionEvidence::NONE,
        true,
        &mut sink,
    )
    .expect("nested init replays");
    let c = op("C_Sign", 7, 200);
    edge.observe_joint_with_resources(
        &c,
        &EffectOrigin::from(&c),
        &[],
        &CompletionEvidence::NONE,
        true,
        &mut sink,
    )
    .expect("nested op replays");
    for effect in &sink {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let scene = JointScene::new();
    let staging = JointStaging::select_s1_only();
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "the nested row promotes its section to v9"
    );
    assert!(
        committed
            .unknown_key_operations
            .iter()
            .any(|row| { row.category == "sign" && row.reason == "same_thread_nested" }),
        "the nested terminal names the neutral same_thread_nested reason: {:?}",
        committed
            .unknown_key_operations
            .iter()
            .map(|row| row.reason)
            .collect::<Vec<_>>()
    );
    assert!(
        committed.key_operations.is_empty(),
        "the nested terminal never binds a proved row"
    );
}

/// Validate a rendered v9 section against the frozen v9 schema file
/// (real `commit` output, not hand-built JSON): version const 9 plus
/// all 15 keys on every proved row. Used by the v9 shape twins in
/// both no-v7 (blank inferred) and v7 (valued inferred) shapes.
fn assert_valid_v9_section(rendered: &serde_json::Value) {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v9.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::options()
        .build(&schema_file)
        .expect("v9 schema builds");
    assert!(
        validator.is_valid(rendered),
        "committed v9 section validates against the frozen v9 schema"
    );
    assert_eq!(rendered["version"], 9);
    for row in rendered["key_operations"].as_array().unwrap() {
        assert_eq!(
            row.as_object().unwrap().len(),
            15,
            "v9 proved rows carry all 15 keys"
        );
    }
}

/// GLM R2 F1 (blocking), production path: a v9 section with a proved
/// row but no v7 content must still render all 15 keys per row. The
/// proved AES sign is mechanism-free (blank inference, no v7), while
/// an internal unknown terminal promotes the section to v9 via its
/// row. Before the fix `commit` stripped `inferred` when `!v7`,
/// emitting schema-invalid 13-key rows in a v9 section.
#[test]
fn key_operation_v9_unknown_row_keeps_blank_inferred_keys() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V9, object_observations_json, observations_version,
    };
    use crate::keymeta::CompletionEvidence;
    use crate::semantics_edge::EffectOrigin;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut assoc_ledger = StagingLedger::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1fu16), (4u8, 1u8, 32u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0, mechanism_free),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    // Internal unknown terminal on another session: promotes to v9
    // via its row, without adding any proved row or v7 content.
    let before = sink.len();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    joint
        .observe_joint_with_resources(
            &c,
            &EffectOrigin::from(&c),
            &[],
            &CompletionEvidence::NONE,
            true,
            &mut sink,
        )
        .expect("internal init replays");
    let c = op("C_Sign", 7, 200);
    joint
        .observe_joint_with_resources(
            &c,
            &EffectOrigin::from(&c),
            &[],
            &CompletionEvidence::NONE,
            true,
            &mut sink,
        )
        .expect("internal op replays");
    for effect in &sink[before..] {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "the internal row promotes its section to v9"
    );
    assert_eq!(committed.key_operations.len(), 1, "one proved row");
    assert!(
        committed.key_operations[0].inferred.is_some(),
        "v9 keeps inferred keys even without v7 content"
    );
    assert!(
        !committed.key_operations[0]
            .inferred
            .as_ref()
            .is_some_and(|keys| keys.is_v7_content()),
        "no v7 content: the v9 trigger alone keeps the keys"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(rendered["version"], 9);
    let row = &rendered["key_operations"][0];
    assert!(
        row.get("inferred_family").is_some() && row.get("inferred_size").is_some(),
        "v9 renders 15 keys per proved row, not 13: {}",
        serde_json::to_string(row).unwrap_or_default()
    );
    assert_valid_v9_section(&rendered);
}

/// GLM R2 F1 (blocking), rowless-gap trigger: a v9 section promoted
/// by a model gap alone (no internal unknown row) must still render
/// all 15 keys per proved row. The nested keygen self-test names the
/// model gap; the proved AES sign stays mechanism-free (blank
/// inference). Before the fix the row-shape decision ran before
/// model gaps were collected, so it missed the v9 trigger and
/// stripped `inferred`.
#[test]
fn key_operation_v9_model_gap_keeps_blank_inferred_keys() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V9, object_observations_json, observations_version,
    };
    use crate::semantics_objects::{ObjectEffect, ObjectGap};
    const PUBLIC: u64 = 0xD2D2_D2D2_D2D2_D2D2;
    const PRIVATE: u64 = 0xD3D3_D3D3_D3D3_D3D3;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
    let mut scene = JointScene::new();
    // Nested self-test first (model only): opens the session, then a
    // same-thread keygen+sign-init nesting that names the precise
    // model gap. No staging/keyuse yet, so no unknown row follows.
    let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
    open.session = Some(SESSION);
    let admitted = admit_call_input(&mut scene, &open);
    scene.adapter.attest_key(&admitted).expect("open attests");
    ingest_call(&mut scene, &open, admitted.h0_ordinal());
    scene.seal().expect("open quantum seals");
    let mut pair = ShapedS1::shaped("C_GenerateKeyPair", CkRv::OK.0, 0, 0);
    pair.pair_results = Some((PUBLIC, PRIVATE));
    let mut selftest_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    selftest_init.input0 = Some((PUBLIC, 1));
    let selftest_sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_init, 1, 3);
    scene.adapter.attest_key(&admitted).expect("init attests");
    let init_pos = admitted.h0_ordinal();
    let admitted = admit_call_input_with_sequence(&mut scene, &selftest_sign, 1, 4);
    scene.adapter.attest_key(&admitted).expect("sign attests");
    let sign_pos = admitted.h0_ordinal();
    let admitted = admit_call_input_with_sequence(&mut scene, &pair, 1, 2);
    scene.adapter.attest_key(&admitted).expect("pair attests");
    let pair_pos = admitted.h0_ordinal();
    ingest_begin_for_position(&mut scene, &pair, pair_pos);
    ingest_begin_for_position(&mut scene, &selftest_init, init_pos);
    ingest_end_for_position(&mut scene, &selftest_init, init_pos);
    ingest_begin_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &selftest_sign, sign_pos);
    ingest_end_for_position(&mut scene, &pair, pair_pos);
    let sealed = scene.seal().expect("nested quantum seals");
    assert!(
        sealed.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved { reason, .. }
                if *reason == ObjectGap::SameThreadNested
        )),
        "the nested self-test names the model gap"
    );
    // Proved AES row after the nesting (staging starts here, so the
    // nested calls never reach keyuse and no unknown row follows).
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
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1fu16), (4u8, 1u8, 32u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0, mechanism_free),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "the rowless model gap promotes its section to v9"
    );
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no unknown row: the gap rides rowless"
    );
    assert_eq!(committed.key_operations.len(), 1, "one proved row");
    assert!(
        committed.key_operations[0].inferred.is_some(),
        "v9 keeps inferred keys even without v7 content"
    );
    assert!(
        !committed.key_operations[0]
            .inferred
            .as_ref()
            .is_some_and(|keys| keys.is_v7_content()),
        "no v7 content: the v9 trigger alone keeps the keys"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(rendered["version"], 9);
    let row = &rendered["key_operations"][0];
    assert!(
        row.get("inferred_family").is_some() && row.get("inferred_size").is_some(),
        "v9 renders 15 keys per proved row, not 13: {}",
        serde_json::to_string(row).unwrap_or_default()
    );
    assert_valid_v9_section(&rendered);
}

/// R3 v7-shape twin: a v9 section WITH valued inferred content (the
/// proved AES sign carries an AES mechanism, so its family infers)
/// plus a nested unknown terminal. Both v9 triggers (valued inferred
/// and nested row) hold; the section validates with 15-key rows.
#[test]
fn key_operation_v9_valued_inferred_validates() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V9, object_observations_json, observations_version,
    };
    use crate::keymeta::CompletionEvidence;
    use crate::semantics_edge::EffectOrigin;
    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut assoc_ledger = StagingLedger::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1fu16), (4u8, 1u8, 32u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, AES_GCM, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let before = sink.len();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    joint
        .observe_joint_with_resources(
            &c,
            &EffectOrigin::from(&c),
            &[],
            &CompletionEvidence::NONE,
            true,
            &mut sink,
        )
        .expect("nested init replays");
    let c = op("C_Sign", 7, 200);
    joint
        .observe_joint_with_resources(
            &c,
            &EffectOrigin::from(&c),
            &[],
            &CompletionEvidence::NONE,
            true,
            &mut sink,
        )
        .expect("nested op replays");
    for effect in &sink[before..] {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V9,
        "nested content promotes to v9 (v7 content present too)"
    );
    assert_eq!(committed.key_operations.len(), 1, "one proved row");
    assert!(
        committed.key_operations[0]
            .inferred
            .as_ref()
            .is_some_and(|keys| keys.is_v7_content()),
        "the AES mechanism values the inferred family (v7 content)"
    );
    let rendered = object_observations_json(&committed);
    assert_valid_v9_section(&rendered);
}

/// Controller ruling v080-nss-ec-double R2 (2026-11-21),
/// production-path negative twin: the same nested shape across two
/// native threads is unprovable re-entry, so the conservative
/// `SameSessionOverlap` fencing stands on both calls, nothing binds,
/// and the precise internal gap is never named.
#[test]
fn key_operation_same_thread_nested_cross_thread_overlap_stays_uncertain() {
    const PUBLIC: u64 = 0xD2D2_D2D2_D2D2_D2D2;
    const PRIVATE: u64 = 0xD3D3_D3D3_D3D3_D3D3;
    let mut scene = JointScene::new();

    // Open the session first so both nested calls resolve it live.
    let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
    open.session = Some(SESSION);
    let admitted = admit_call_input(&mut scene, &open);
    scene.adapter.attest_key(&admitted).expect("open attests");
    ingest_call(&mut scene, &open, admitted.h0_ordinal());
    scene.seal().expect("open quantum seals");

    let mut pair = ShapedS1::shaped("C_GenerateKeyPair", CkRv::OK.0, 0, 0);
    pair.pair_results = Some((PUBLIC, PRIVATE));
    let mut nested = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    nested.input0 = Some((PUBLIC, 1));

    // Admit in begin order with per-thread journal sequences: the
    // outer keygen on thread 1, the nested init on thread 2.
    let outer_admitted = admit_call_input_with_sequence(&mut scene, &pair, 1, 2);
    scene
        .adapter
        .attest_key(&outer_admitted)
        .expect("outer attests");
    let outer_pos = outer_admitted.h0_ordinal();
    let inner_admitted = admit_call_input_with_sequence(&mut scene, &nested, 2, 1);
    scene
        .adapter
        .attest_key(&inner_admitted)
        .expect("inner attests");
    let inner_pos = inner_admitted.h0_ordinal();

    // Ingest in wire order: outer BEGIN, nested BEGIN/END, outer END.
    ingest_begin_for_position(&mut scene, &pair, outer_pos);
    ingest_begin_for_position(&mut scene, &nested, inner_pos);
    ingest_end_for_position(&mut scene, &nested, inner_pos);
    ingest_end_for_position(&mut scene, &pair, outer_pos);
    let sealed = scene.seal().expect("nested quantum seals");

    // Both nested calls stay fenced with no objects.
    let pair_id = crate::kinds::function_id("C_GenerateKeyPair").unwrap();
    let init_id = crate::kinds::function_id("C_SignInit").unwrap();
    let nested: Vec<_> = sealed
        .prefix
        .settled()
        .iter()
        .filter(|settled| settled.function == pair_id || settled.function == init_id)
        .collect();
    assert_eq!(nested.len(), 2, "both nested calls settled");
    for settled in nested {
        let ticket = settled.ticket;
        assert!(
            sealed.effects.effects.iter().any(|effect| matches!(
                effect,
                crate::semantics_objects::ObjectEffect::Unresolved {
                    call,
                    reason: crate::semantics_objects::ObjectGap::SameSessionOverlap,
                } if *call == ticket
            )),
            "cross-thread overlap stays conservative"
        );
    }
    assert!(
        !sealed.effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Unresolved {
                reason: crate::semantics_objects::ObjectGap::SameThreadNested,
                ..
            }
        )),
        "cross-thread overlap names no internal gap"
    );
    assert!(
        !sealed.effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Created { .. }
        )),
        "nothing binds across the unprovable overlap"
    );
    assert!(scene.model.project().objects.is_empty());
}

/// G11/H9-§1: proof-only refusal falls back once through ordinary S1
/// with an explicit complete H3 stream; real loss invalidates before
/// history-only disposal and starts no old machine.
#[test]
fn key_operation_fallback_and_history_loss() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    // --- Proof-only refusal: the own birth proof mismatches, H3 is clean. ---
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    let mut staged_facts = Vec::new();
    for call in sign_flow().into_iter().take(3) {
        staged_facts.push(prepare_call(&mut scene, &mut staging, &call).0);
    }
    // Seal under an invalid own birth proof: no loss is fenced.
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
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);

    // Without a complete H3 stream the fallback holds: pending work
    // below the watermark is journal silence, not completeness.
    let mut pending_source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean_pending(
        u64::MAX,
        Some(1),
    ));
    let (outcome, refused) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut pending_source,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut joint_sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::HeldForCompleteness);
    assert_eq!(refused, 0);
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(joint.calls(), 0, "nothing reduced before completeness");

    // With the explicit complete stream, retained calls replay once
    // in original order through ordinary S1, then S1Only forever.
    let mut clean_source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, refused) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean_source,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut joint_sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 3 });
    assert_eq!(refused, 0);
    assert_eq!(staging.mode(), FeedMode::S1Only);
    for facts in &staged_facts {
        let origin = EffectOrigin::from(facts);
        direct.observe_with_effects(facts, &origin, &mut direct_sink);
    }
    assert_eq!(
        strip_receipts(&joint_sink),
        direct_sink,
        "fallback equals direct S1"
    );
    assert_s1_equal(&joint, &direct);
    assert_eq!((joint.started(), joint.completed()), (1, 1));
    // Fresh calls after fallback reduce directly, never stage.
    let fresh = SemanticCall {
        function: "C_Sign".into(),
        ..SemanticCall::default()
    };
    let origin = EffectOrigin::from(&fresh);
    assert_eq!(
        staging.stage(fresh, origin, 99, scene.adapter.ledger_mut()),
        Err(StagingRefusal::NotJoint)
    );

    // --- Real loss: the seal-time fault cell regressed (native fault). ---
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    // One live machine before the loss.
    let (live, _) = prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    assert!(live.function == "C_SignInit");
    let success = scene.seal().expect("first quantum seals");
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
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    assert_eq!(refused, 0);
    assert_eq!(joint.started(), 1);
    assert!(joint.has_live_operations());
    // Two more staged, then the fault cell regresses under the seal.
    for call in [
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    ] {
        prepare_call(&mut scene, &mut staging, &call);
    }
    let failure = scene
        .seal_with_fault(7, 6)
        .expect_err("regressed fault cell voids the seal");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, refused) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut joint_sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::Degraded { disposed: 2 });
    assert_eq!(refused, 0);
    // Live authority invalidated first: the machine ends Unknown in
    // the sink before any disposal accounting.
    assert_eq!(joint_sink.len(), 2);
    assert_eq!(ended(&joint_sink[1]).2, OperationOutcome::Unknown);
    assert_eq!((joint.started(), joint.unknown()), (1, 1));
    assert_eq!(joint.calls(), 1, "disposal reduces nothing");
    assert_eq!(staging.history_disposed(), 2);
    assert_eq!(staging.mode(), FeedMode::S1Only);
    // The same incarnation continues S1Only: fresh H3 calls reduce
    // directly through ordinary S1.
    let mut fresh = SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: RSA_PKCS,
        capture: init_capture(),
        ..SemanticCall::default()
    };
    fresh.ts_ns = 999;
    let origin = EffectOrigin::from(&fresh);
    joint.observe_with_effects(&fresh, &origin, &mut joint_sink);
    assert_eq!(joint.started(), 2);
    assert_eq!(joint_sink.len(), 3);
}
