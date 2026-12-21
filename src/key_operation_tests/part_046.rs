
/// Weaker evidence never disturbs valued states: unlisted mechanisms
/// and unknown lengths after a value keep the value (counted).
#[test]
fn keymeta_weaker_evidence_never_disturbs_valued() {
    use crate::semantics_key_use::{FamilyState, SizeInput, SizeState};
    let mut family = FamilyState::default();
    family.accumulate_family(None, 0x0001);
    family.accumulate_family(None, 0x0500);
    assert_eq!(family.status, InferredStatus::Inferred);
    assert_eq!(family.value, Some(KeyFamily::Rsa));
    assert_eq!(family.completions, 2);
    assert_eq!(family.reason, None);
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0001),
        Some(EvidenceTag::SignOutput),
        SizeInput::Value(256),
    );
    size.accumulate_size(
        None,
        None,
        Some(0x1087),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(100),
    );
    assert_eq!(size.status, InferredStatus::Inferred);
    assert_eq!(size.completions, 2);
}

/// A later classified size replaces a detail-less `unsupported`
/// (flips to `inferred` with the new value); unknown evidence never
/// disturbs an unsupported one.
#[test]
fn keymeta_unsupported_yields_to_valued_pins_against_unknown() {
    use crate::semantics_key_use::{FamilyState, SizeInput, SizeState};
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0121),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(64),
    );
    assert_eq!(size.status, InferredStatus::Unsupported);
    size.accumulate_size(
        None,
        None,
        Some(0x0001),
        Some(EvidenceTag::SignOutput),
        SizeInput::Value(256),
    );
    assert_eq!(size.status, InferredStatus::Inferred);
    assert_eq!(size.reason, None);
    assert_eq!(
        size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        })
    );
    assert_eq!(size.completions, 2);
    let mut size = SizeState::default();
    size.accumulate_size(
        None,
        None,
        Some(0x0121),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(64),
    );
    size.accumulate_size(
        None,
        None,
        Some(0x1087),
        Some(EvidenceTag::EncryptOutput),
        SizeInput::Value(100),
    );
    assert_eq!(size.status, InferredStatus::Unsupported);
    assert_eq!(size.reason, Some(crate::keymeta::REASON_NO_LENGTH_MAP));
    assert_eq!(size.completions, 2);
    let mut family = FamilyState::default();
    family.accumulate_family(None, 0x0001);
    family.accumulate_family(None, 0x1044);
    family.accumulate_family(None, 0x0360);
    assert_eq!(family.status, InferredStatus::Conflicting);
    assert_eq!(family.value, Some(KeyFamily::Rsa));
    assert_eq!(family.conflict_value, Some(KeyFamily::Ec));
    assert_eq!(family.further, 0);
    assert_eq!(family.completions, 3);
}

/// Wrapped rows count their wrap mechanisms (family evidence of
/// the operation-key limit), so the named reason shows with support.
#[test]
fn keymeta_wrapped_row_counts_wrap_mechanisms() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_OPERATION_KEY_ONLY)
    );
    assert_eq!(inferred.family.completions, 1);
}

/// Zero-completion reasons never trigger v7 on their own: a row with
/// only absent-evidence reasons stays below v7 (JSON-identical to
/// blank), while `-v` still names the reasons.
#[test]
fn observations_version_no_evidence_stays_below_v7() {
    use crate::key_operation_projection::{
        KeyAggRow, ObjectObservations, ObsStatus, observations_version,
    };
    use crate::semantics_key_use::{FamilyState, SizeState};
    let mut observations = ObjectObservations::unavailable(1, "none");
    observations.status = ObsStatus::Populated;
    observations.reason = "none";
    observations.key_operations = vec![KeyAggRow {
        instance: "i3".to_string(),
        object: 7,
        category: "sign",
        role: "key",
        metadata_at_use: "rsa_2048",
        unit: "operations",
        started: 1,
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        key_join_lost: 0,
        inferred: Some(RowInference {
            family: FamilyState::default(),
            size: SizeState {
                status: InferredStatus::Unknown,
                detail: None,
                completions: 0,
                conflict_detail: None,
                further: 0,
                reason: Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE),
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        }),
        type_established: false,
    }];
    assert_eq!(observations_version(&observations), 1);
}

/// Frozen v1, live: a query-established scene with mechanism-free
/// operations renders v1 (no inference trips without mechanism or
/// length evidence) with frozen 13 key-row keys and two-key object
/// fields — the restored mechanism-free negative control.
#[test]
fn key_operation_frozen_v1_renders_without_mechanisms() {
    use crate::key_operation_projection::contract::{FIELD_KEYS, KEY_ROW_KEYS};
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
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
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 1);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "aes_256",
        "the control row proves the scene is live"
    );
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
    for block in ["requested", "established"] {
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
        ] {
            assert_eq!(
                keys_of(&section["objects"][0][block][field]),
                table(&FIELD_KEYS),
                "v1 {block}.{field} stays byte-stable"
            );
        }
    }
}

/// Frozen v2, live: a mechanism-free KEM decapsulation renders v2
/// (KEM creation/role labels, no inference) with frozen row keys.
#[test]
fn key_operation_frozen_v2_kem_without_mechanisms() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V2, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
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
    drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped(
            "C_DecapsulateKey",
            CkRv::OK.0,
            0,
            capture::MECHANISM_NONE | capture::OUTPUT_NONE,
        ),
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V2);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 2);
    let rendered = serde_json::to_string(&section).unwrap();
    assert!(rendered.contains("\"decapsulation_key\""), "{rendered}");
    assert!(rendered.contains("\"decapsulate\""), "{rendered}");
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
}

/// Frozen v3, live: proved rows beside a not-attributed count render
/// v3 with frozen row keys (a healthy feed joined with a
/// proof-refused fallback census).
#[test]
fn key_operation_frozen_v3_unattributed_with_rows() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V3, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    let instance = RegistryInstanceId::from_raw(3);
    // Healthy feed: v1 rows (query-established AES, mechanism-free sign).
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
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
    // Fallback census: replayed S1 counts as not attributed.
    let mut fall_scene = JointScene::new();
    let fall_bootstrap = fall_scene.bootstrap();
    let mut fall_staging = JointStaging::select_joint(Some(&fall_bootstrap));
    let mut fall_edge = EdgeSemantics::default();
    let mut fall_keyuse = KeyUseReducer::new();
    let mut fall_sink = Vec::new();
    for call in sign_flow()[0..3].iter() {
        prepare_call(&mut fall_scene, &mut fall_staging, call);
    }
    let failure = fall_scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &fall_bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = fall_staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &fall_scene.model,
        fall_scene.adapter.ledger_mut(),
        &mut fall_edge,
        &mut fall_keyuse,
        instance,
        &mut fall_sink,
        None,
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 3 }
    ));
    let committed = commit(
        1,
        &[&staging, &fall_staging],
        &scene.model.project(),
        &keyuse,
    );
    assert_eq!(committed.status, ObsStatus::Partial);
    assert_eq!(committed.reason, "proof_refused_fallback");
    assert!(
        !committed.unattributed.is_empty(),
        "the fallback census counts"
    );
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V3);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 3);
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
}

/// Frozen v4, live: label-less proved rows (no query, no template)
/// with mechanism-free operations render v4 with frozen row keys.
#[test]
fn key_operation_frozen_v4_unknown_metadata_without_mechanisms() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V4, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut flow = sign_flow();
    flow[1] = ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0, mechanism_free);
    for call in flow[0..3].iter() {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            call,
        );
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V4);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 4);
    assert!(
        section["key_operations"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["metadata_at_use"] == "unknown"),
        "a label-less row selects v4"
    );
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
}

/// Frozen v5, live: PQC-established rows with mechanism-free
/// operations render v5 (PQC content, no inference) with frozen keys.
#[test]
fn key_operation_frozen_v5_pqc_without_mechanisms() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V5, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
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
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x4a), (7u8, 1u8, 2u16)],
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
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V5);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 5);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "ml_dsa_65",
        "the key row carries the PQC label"
    );
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
}

/// Frozen v6, live: an old-vocabulary creation (non-`query` sources)
/// with mechanism-free operations renders v6 with frozen keys.
#[test]
fn key_operation_frozen_v6_newsite_without_mechanisms() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    let mechanism_free = capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL;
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
        &ShapedS1 {
            request_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1f), (4u8, 1u8, 32u16)],
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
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
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V6);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "aes_256",
        "the key row carries the promoted AES label"
    );
    assert_eq!(
        section["objects"][0]["established"]["value_len"]["source"],
        "creation_success"
    );
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(
        keys_of(&section["key_operations"][0]),
        table(&KEY_ROW_KEYS),
        "frozen 13 row keys"
    );
}

/// Size further-details count distinct sizes, never completions:
/// repeats of the third size leave `further` at 1 while the block
/// total keeps counting.
#[test]
fn keymeta_size_further_counts_distinct_once() {
    use crate::semantics_key_use::{SizeInput, SizeState};
    let mut state = SizeState::default();
    for length in [256u64, 384, 128, 128, 128] {
        state.accumulate_size(
            None,
            None,
            Some(0x0001),
            Some(EvidenceTag::SignOutput),
            SizeInput::Value(length),
        );
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.further, 1);
    assert_eq!(state.completions, 5);
}

/// A terminal after its join is lost types and sizes nothing: the
/// proved row closes `key_join_lost`, the terminal counts once in
/// the unknown summary, and no family, size or mismatch accrues to
/// the historic key.
#[test]
fn keymeta_lost_join_has_no_inference() {
    use crate::semantics_key_use::{UNKNOWN_CATEGORIES, UNKNOWN_REASONS};
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.keyuse.retire_object(ids[0]);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        Some(255),
    );
    let buckets: Vec<_> = ctx.keyuse.aggregates().values().collect();
    assert_eq!(buckets.len(), 1, "one proved bucket");
    assert_eq!(
        (buckets[0].completed, buckets[0].key_join_lost),
        (0, 1),
        "the retired row closes lost, never completed"
    );
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == "sign")
        .expect("sign category");
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == "key_join_lost")
        .expect("lost reason");
    let unknown = &ctx.keyuse.unknown_counters()[cat * UNKNOWN_REASONS.len() + why];
    assert_eq!(unknown.completed, 1, "the terminal routes once to unknown");
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the row retains its inference entry");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.value, None);
    assert_eq!(inferred.family.completions, 0);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.detail, None);
    assert_eq!(inferred.size.completions, 0);
    assert_eq!(
        ctx.keyuse.key_use_evidence().corroboration_mismatches,
        0,
        "a lost join feeds no mismatch denominator"
    );
}

/// The intact-binding control for the lost-join negative: the same
/// terminal through a live binding infers family and size and counts
/// its corroboration mismatch.
#[test]
fn keymeta_intact_join_infers_through_same_terminal() {
    use crate::semantics_key_use::{UNKNOWN_CATEGORIES, UNKNOWN_REASONS};
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        Some(255),
    );
    let buckets: Vec<_> = ctx.keyuse.aggregates().values().collect();
    assert_eq!(buckets.len(), 1, "one proved bucket");
    assert_eq!(
        (buckets[0].completed, buckets[0].key_join_lost),
        (1, 0),
        "the live row completes"
    );
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == "sign")
        .expect("sign category");
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == "key_join_lost")
        .expect("lost reason");
    let unknown = &ctx.keyuse.unknown_counters()[cat * UNKNOWN_REASONS.len() + why];
    assert_eq!(unknown.completed, 0, "no lost terminal routes unknown");
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        })
    );
    assert_eq!(inferred.size.completions, 1);
    assert_eq!(
        ctx.keyuse.key_use_evidence().corroboration_mismatches,
        1,
        "the live terminal disagrees with its corroboration"
    );
}

/// Size further-details stay distinct past the remembered cap: 67
/// admitted RSA lengths plus two repeats of the last count 65
/// further distinct values, never 67, while the first two details
/// stay pinned.
#[test]
fn keymeta_size_further_stays_distinct_past_cap() {
    use crate::semantics_key_use::{SizeInput, SizeState};
    let mut state = SizeState::default();
    let mut lengths: Vec<u64> = (128u64..=194u64).collect();
    lengths.push(194);
    lengths.push(194);
    assert_eq!(lengths.len(), 69, "67 distinct plus two repeats");
    for length in lengths {
        state.accumulate_size(
            None,
            None,
            Some(0x0001),
            Some(EvidenceTag::SignOutput),
            SizeInput::Value(length),
        );
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.completions, 69);
    assert_eq!(
        state.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(1024),
            modulus_bytes: 128,
        }),
        "the first length stays pinned"
    );
    assert_eq!(
        state.conflict_detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: None,
            modulus_bytes: 129,
        }),
        "the second length stays pinned"
    );
    assert_eq!(
        state.further, 65,
        "65 additional distinct values, repeats never recount"
    );
}
