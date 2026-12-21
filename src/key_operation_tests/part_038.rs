
/// F16: the section version follows the content. A scene whose
/// object carries an established parameter set renders v7 (PQC
/// content plus inference) with the `parameter_set` key in every
/// metadata block and the PQC label on its key row; the
/// mechanism-free frozen twins pin v5 and v1 below.
#[test]
fn key_operation_pqc_version_follows_content() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V7, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    // Both scenes sign with the ML-DSA mechanism id (0x1d): labels
    // come from established key metadata, never from the mechanism.
    fn commit_scene(
        getattr_cells: Vec<(u8, u8, u16)>,
    ) -> crate::key_operation_projection::ObjectObservations {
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
            getattr_cells,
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
            &ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0x1d, init_capture()),
        );
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        );
        commit(1, &[&staging], &scene.model.project(), &keyuse)
    }
    let pqc = commit_scene(vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x4a), (7u8, 1u8, 2u16)]);
    assert_eq!(observations_version(&pqc), OBSERVATIONS_VERSION_V7);
    let section = object_observations_json(&pqc);
    assert_eq!(section["version"], 7);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "ml_dsa_65",
        "the key row carries the PQC label"
    );
    let established = &section["objects"][0]["established"];
    assert_eq!(established["key_type"]["value"], 0x4a);
    assert_eq!(established["parameter_set"]["status"], "value");
    assert_eq!(established["parameter_set"]["value"], 2);
    assert_eq!(
        section["objects"][0]["queries"]["parameter_set"],
        "established"
    );
    assert_eq!(section["objects"][0]["label"], "ml_dsa_65");
    // Control: RSA metadata renders v7 (the sign infers) with
    // seven-key blocks; the mechanism-free frozen twin pins v1.
    let rsa = commit_scene(vec![
        (1u8, 1u8, 3u16),
        (2u8, 1u8, 0u16),
        (5u8, 1u8, 2048u16),
    ]);
    assert_eq!(
        observations_version(&rsa),
        crate::key_operation_projection::OBSERVATIONS_VERSION_V7
    );
    let control = object_observations_json(&rsa);
    assert_eq!(control["version"], 7);
    assert_eq!(
        control["key_operations"][0]["metadata_at_use"], "rsa_2048",
        "the control row proves the scene is live"
    );
    for block in ["requested", "established"] {
        // JSON maps iterate sorted; the contract pins the set.
        let mut keys: Vec<&str> = control["objects"][0][block]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = vec![
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
            "parameter_set",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected, "{block} keeps seven keys");
    }
    assert_eq!(
        control["objects"][0]["queries"]["parameter_set"], "not_queried",
        "no parameter_set query outcome on the control row"
    );
    fn assert_seven_key_blocks(section: &serde_json::Value) {
        for block in ["requested", "established"] {
            let mut keys: Vec<&str> = section["objects"][0][block]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            let mut expected = vec![
                "class",
                "key_type",
                "token",
                "value_len",
                "modulus_bits",
                "ec_params",
                "parameter_set",
            ];
            expected.sort_unstable();
            assert_eq!(keys, expected, "{block} carries seven keys");
        }
        assert!(
            section["objects"][0]["queries"]
                .as_object()
                .unwrap()
                .get("parameter_set")
                .is_some(),
            "parameter_set query outcome at v5"
        );
    }
    assert_seven_key_blocks(&section);
    // F16 residual (review item 3): every v5 trigger, not only a
    // present label. A PQC key-type scalar alone (73/74/75, no set)
    // renders v7 here (the sign infers); the frozen twin pins the
    // bare v5 trigger.
    for key_type in [0x49u16, 0x4a, 0x4b] {
        let bare = commit_scene(vec![(1u8, 1u8, 2u16), (2u8, 1u8, key_type)]);
        assert_eq!(
            observations_version(&bare),
            OBSERVATIONS_VERSION_V7,
            "key type {key_type:#x} alone versions v7"
        );
        let section = object_observations_json(&bare);
        assert_eq!(section["version"], 7);
        assert_seven_key_blocks(&section);
        assert_eq!(
            section["objects"][0]["established"]["key_type"]["value"],
            key_type
        );
        assert_eq!(
            section["objects"][0]["established"]["parameter_set"]["status"],
            "unknown"
        );
        assert!(section["objects"][0]["label"].is_null());
        let rows = section["key_operations"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "no label: one unknown-metadata row");
        assert_eq!(rows[0]["category"], "sign");
        assert_eq!(rows[0]["metadata_at_use"], "unknown", "no guessed label");
        assert_eq!(rows[0]["completed"], 1);
    }
    // A parameter-set query outcome alone renders v7 (the sign
    // infers): the RSA row stays proved (the scene is live) while
    // the refused set query carries no scalar.
    let queried = commit_scene(vec![
        (1u8, 1u8, 3u16),
        (2u8, 1u8, 0u16),
        (5u8, 1u8, 2048u16),
        (7u8, 2u8, 0u16),
    ]);
    assert_eq!(
        observations_version(&queried),
        OBSERVATIONS_VERSION_V7,
        "a parameter-set query alone versions v7"
    );
    let section = object_observations_json(&queried);
    assert_eq!(section["version"], 7);
    assert_seven_key_blocks(&section);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "rsa_2048",
        "the control row proves the scene is live"
    );
    assert_eq!(
        section["objects"][0]["queries"]["parameter_set"],
        "unsupported"
    );
    assert_eq!(
        section["objects"][0]["established"]["parameter_set"]["status"],
        "unknown"
    );
    // A PQC keygen template renders v7 (the sign infers): R2
    // new-site success promotes the requested scalars to established
    // (with `creation_success` sources), but the mismatched secret
    // class still withholds the label, so the row stays unknown.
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
            request_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x49), (7u8, 1u8, 2u16)],
            ..ShapedS1::shaped("C_GenerateKey", CkRv::OK.0, 0x0f, 0)
        },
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let requested_only = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&requested_only),
        OBSERVATIONS_VERSION_V7,
        "a promoted PQC keygen template versions v7"
    );
    let section = object_observations_json(&requested_only);
    assert_eq!(section["version"], 7);
    assert_seven_key_blocks(&section);
    assert_eq!(
        section["objects"][0]["requested"]["key_type"]["value"],
        0x49
    );
    assert_eq!(
        section["objects"][0]["requested"]["parameter_set"]["value"],
        2
    );
    assert_eq!(
        section["objects"][0]["established"]["parameter_set"]["status"], "value",
        "R2 new-site: success promotes the requested set"
    );
    assert_eq!(
        section["objects"][0]["established"]["parameter_set"]["value"],
        2
    );
    assert!(section["objects"][0]["label"].is_null());
    let rows = section["key_operations"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "requested-only: one unknown-metadata row");
    assert_eq!(rows[0]["category"], "sign");
    assert_eq!(rows[0]["metadata_at_use"], "unknown", "no guessed label");
    assert_eq!(rows[0]["completed"], 1);
}

/// F16: the PQC constructor refuses everything outside the valid
/// family/code pairs — wrong families, out-of-range codes and zero —
/// while every valid pair builds.
#[test]
fn key_operation_pqc_label_constructor_refuses_invalid_pairs() {
    use crate::semantics_objects::{KeyLabel, PqcCode};
    for (key_type, set, code) in [
        (0x4a, 1, PqcCode::MlDsa44),
        (0x4a, 2, PqcCode::MlDsa65),
        (0x4a, 3, PqcCode::MlDsa87),
        (0x49, 1, PqcCode::MlKem512),
        (0x49, 2, PqcCode::MlKem768),
        (0x49, 3, PqcCode::MlKem1024),
        (0x4b, 1, PqcCode::SlhDsaSha2128s),
        (0x4b, 6, PqcCode::SlhDsaShake192s),
        (0x4b, 12, PqcCode::SlhDsaShake256f),
    ] {
        assert_eq!(
            KeyLabel::pqc(key_type, set),
            Some(KeyLabel::Pqc(code)),
            "({key_type:#x}, {set}) builds"
        );
    }
    for (key_type, set) in [
        (0x4a, 0),
        (0x4a, 4),
        (0x4a, 12),
        (0x49, 0),
        (0x49, 4),
        (0x49, 13),
        (0x4b, 0),
        (0x4b, 13),
        (0x4b, 0xffff),
        (0x48, 2),
        (0x4c, 2),
        (0x00, 2),
        (0x03, 2),
    ] {
        assert_eq!(
            KeyLabel::pqc(key_type, set),
            None,
            "({key_type:#x}, {set}) refuses"
        );
    }
}

/// F16 residual (review item 1): the publication rule the allowlist
/// now states. A classified parameter-set word publishes its scalar
/// beside whatever key type the same view established — here RSA
/// with code 2, a valid-code/wrong-family pair — while only a
/// same-view PQC key type with a family-valid code labels. The use
/// rows under the honest `unknown` label; the scalar is not withheld.
#[test]
fn key_operation_pqc_wrong_family_pair_publishes_scalar_without_label() {
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V7, object_observations_json, observations_version,
    };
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
            getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (7u8, 1u8, 2u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V7,
        "the classified word versions v7 beside any key type"
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 7);
    let established = &section["objects"][0]["established"];
    assert_eq!(established["key_type"]["value"], 0);
    assert_eq!(established["parameter_set"]["status"], "value");
    assert_eq!(
        established["parameter_set"]["value"], 2,
        "the scalar publishes beside the RSA key type"
    );
    assert!(
        section["objects"][0]["label"].is_null(),
        "a wrong-family pair labels nothing"
    );
    let rows = section["key_operations"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "no label: one unknown-metadata row");
    assert_eq!(rows[0]["category"], "sign");
    assert_eq!(rows[0]["metadata_at_use"], "unknown", "no guessed label");
    assert_eq!(rows[0]["completed"], 1);
}

/// F16 residual (review item 4): the ML-KEM labelled path rows
/// proved. GET (class 2, 0x49, set 2) then `C_EncapsulateKey`
/// completes one (`encapsulate`, `encapsulation_key`, `ml_kem_768`)
/// proved row at v5; the decapsulate twin (class 3) rows
/// (`decapsulate`, `decapsulation_key`, `ml_kem_768`).
#[test]
fn key_operation_kem_labelled_input_rows_proved() {
    use crate::key_operation_projection::{OBSERVATIONS_VERSION_V7, observations_version};
    for (name, category, role, class, capture) in [
        (
            "C_EncapsulateKey",
            "encapsulate",
            "encapsulation_key",
            2u16,
            kem_encap_capture(),
        ),
        (
            "C_DecapsulateKey",
            "decapsulate",
            "decapsulation_key",
            3u16,
            kem_decap_capture(),
        ),
    ] {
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
                getattr_cells: vec![(1u8, 1u8, class), (2u8, 1u8, 0x49u16), (7u8, 1u8, 2u16)],
                ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
            },
        );
        drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture),
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            observations_version(&committed),
            OBSERVATIONS_VERSION_V7,
            "{name}: the labelled use versions v7"
        );
        assert_eq!(committed.key_operations.len(), 1, "{name}: one proved row");
        let row = &committed.key_operations[0];
        assert_eq!(row.category, category, "{name}: category");
        assert_eq!(row.role, role, "{name}: role");
        assert_eq!(
            row.metadata_at_use, "ml_kem_768",
            "{name}: the established label rows"
        );
        assert_eq!(row.completed, 1, "{name}: completed");
        assert!(
            committed.unknown_key_operations.is_empty(),
            "{name}: nothing partitions unknown"
        );
    }
}

/// Keymeta §6/K5 source twin: a complete creation template honored by
/// a successful return promotes with per-field source
/// `creation_success` — visible on the objects[] established block,
/// with queries staying `not_queried` (no read-back happened).
#[test]
fn key_operation_newsite_promoted_field_carries_creation_source() {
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
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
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
    let section = object_observations_json(&committed);
    let established = &section["objects"][0]["established"];
    for field in ["class", "key_type", "value_len"] {
        assert_eq!(
            established[field]["status"], "value",
            "{field}: the honored template establishes"
        );
        assert_eq!(
            established[field]["source"], "creation_success",
            "{field}: promoted facts carry their source"
        );
    }
    assert_eq!(established["key_type"]["value"], 0x1f);
    assert_eq!(established["value_len"]["value"], 32);
    let queries = &section["objects"][0]["queries"];
    for field in ["class", "key_type", "value_len"] {
        assert_eq!(
            queries[field], "not_queried",
            "{field}: promotion records the creation result, never a read-back"
        );
    }
}

/// Keymeta §6/K5 source twin: a field established by an attribute
/// query carries source `query`, distinct from promoted facts. The
/// HKDF values force section v6 (sources render at v6+ only; v1
/// stays byte-stable without them).
#[test]
fn key_operation_newsite_queried_field_carries_query_source() {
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
            getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x42u16), (4u8, 1u8, 48u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    assert_eq!(section["objects"][0]["label"], "hkdf_384");
    let established = &section["objects"][0]["established"];
    for field in ["class", "key_type", "value_len"] {
        assert_eq!(
            established[field]["status"], "value",
            "{field}: the query establishes"
        );
        assert_eq!(
            established[field]["source"], "query",
            "{field}: queried facts carry their source"
        );
    }
}

/// Keymeta §6 source twin: `CKA_TOKEN` never promotes. The same
/// template's finite class, key type and value length establish with
/// `creation_success`, while the token slot stays unknown with a null
/// source — token persistence keeps its query-established bar.
#[test]
fn key_operation_newsite_token_request_never_promotes() {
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
        &ShapedS1 {
            request_cells: vec![
                (1u8, 1u8, 4u16),
                (2u8, 1u8, 0x1f),
                (3u8, 1u8, 1u16),
                (4u8, 1u8, 32u16),
            ],
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    let established = &section["objects"][0]["established"];
    for field in ["class", "key_type", "value_len"] {
        assert_eq!(
            established[field]["source"], "creation_success",
            "{field}: the finite template promotes"
        );
    }
    assert_eq!(
        established["token"]["status"], "unknown",
        "a TOKEN request never promotes"
    );
    assert!(
        established["token"]["source"].is_null(),
        "an unpromoted slot carries no source"
    );
}

/// R2 new-site: the v6 schema pins the extended metadata contract —
/// the metadata_label enum extended by exactly the sixteen new-site
/// labels, the key-type enum extended by exactly CKK_HKDF (66), the
/// value-len enum extended by exactly 12/48, and the curve enum
/// extended by exactly the four Montgomery/Edwards names. Every new
/// `KeyLabel` renders its label, and the v6 trigger agrees with the
/// table on all 47 labels.
#[test]
fn key_operation_schema_v6_pins_newsite_metadata_contract() {
    use crate::key_operation_projection::contract::{
        CURVE_LABELS, CURVE_LABELS_V6, FIELD_KEYS, FIELD_KEYS_V6, METADATA_LABELS_V5,
        METADATA_LABELS_V6,
    };
    use crate::key_operation_projection::{is_newsite_curve_name, is_newsite_metadata_label};
    use crate::semantics_key_use::metadata_label;
    use crate::semantics_objects::KeyLabel;
    use p11scope_ebpf_common::object_policy::SafeCurve;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v6.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let sorted = |values: Vec<String>| -> Vec<String> {
        let mut owned = values;
        owned.sort();
        owned
    };
    let required = |pointer: &str| -> Vec<String> {
        sorted(
            schema
                .pointer(pointer)
                .expect("pointer present")
                .as_array()
                .expect("array")
                .iter()
                .map(|key| key.as_str().unwrap().to_string())
                .collect(),
        )
    };
    let numbers = |pointer: &str| -> Vec<u64> {
        schema
            .pointer(pointer)
            .expect("pointer present")
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|value| value.as_u64())
            .collect()
    };
    let names = |pointer: &str| -> Vec<String> {
        sorted(
            schema
                .pointer(pointer)
                .expect("pointer present")
                .as_array()
                .expect("array")
                .iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect(),
        )
    };
    assert_eq!(schema["properties"]["version"]["const"], 6);
    assert_eq!(
        required("/$defs/metadata_label/enum"),
        sorted(
            METADATA_LABELS_V6
                .iter()
                .map(|label| label.to_string())
                .collect()
        )
    );
    assert_eq!(
        numbers("/$defs/metadata_field_key_type/properties/value/enum"),
        vec![0, 1, 2, 3, 4, 16, 31, 64, 65, 66, 73, 74, 75],
        "key-type enum gains exactly CKK_HKDF"
    );
    assert_eq!(
        numbers("/$defs/metadata_field_value_len/properties/value/enum"),
        vec![12, 16, 24, 32, 48],
        "value-len enum gains exactly 12/48"
    );
    assert_eq!(
        names("/$defs/metadata_field_curve/properties/value/enum"),
        sorted(
            CURVE_LABELS_V6
                .iter()
                .map(|name| name.to_string())
                .collect()
        )
    );
    // Keymeta §6/K5: every v6 metadata field carries the per-field
    // `source` key beside status/value; the frozen v1–v5 field shape
    // is unchanged. Controller KEYMETA-T1 rulings 2026-11-16, ruling
    // 2: every v6 metadata field also carries the per-field `reason`
    // key, naming why an unseen field stays unknown on a truncated
    // template (null everywhere else).
    assert_eq!(FIELD_KEYS.to_vec(), vec!["status", "value"]);
    assert_eq!(
        FIELD_KEYS_V6.to_vec(),
        vec!["status", "value", "source", "reason"]
    );
    for def in [
        "metadata_field_class",
        "metadata_field_key_type",
        "metadata_field_token",
        "metadata_field_value_len",
        "metadata_field_modulus_bits",
        "metadata_field_curve",
        "metadata_field_parameter_set",
    ] {
        assert_eq!(
            required(&format!("/$defs/{def}/required")),
            sorted(FIELD_KEYS_V6.iter().map(|key| key.to_string()).collect()),
            "{def}: v6 fields require status, value, source and reason"
        );
        assert_eq!(
            names(&format!("/$defs/{def}/properties/source/enum")),
            vec!["creation_success".to_string(), "query".to_string()],
            "{def}: the source enum is exactly the two provenances"
        );
        assert_eq!(
            schema
                .pointer(&format!("/$defs/{def}/properties/source/enum"))
                .expect("pointer present")
                .as_array()
                .expect("array")
                .len(),
            3,
            "{def}: the source enum admits null beside the two provenances"
        );
        assert_eq!(
            names(&format!("/$defs/{def}/properties/reason/enum")),
            vec![
                "curve unusable for key type".to_string(),
                "template partly read".to_string(),
                "template truncated (first 8 attributes captured)".to_string(),
                "template value outside approved finite set".to_string(),
            ],
            "{def}: the reason enum is exactly the four closed reasons"
        );
        assert_eq!(
            schema
                .pointer(&format!("/$defs/{def}/properties/reason/enum"))
                .expect("pointer present")
                .as_array()
                .expect("array")
                .len(),
            5,
            "{def}: the reason enum admits null beside the four reasons"
        );
    }
    // The v6 tables extend their frozen parents by exactly the
    // new-site rows.
    assert_eq!(METADATA_LABELS_V6.len(), METADATA_LABELS_V5.len() + 16);
    assert_eq!(
        METADATA_LABELS_V6[..31].to_vec(),
        METADATA_LABELS_V5.to_vec()
    );
    assert_eq!(CURVE_LABELS_V6.len(), CURVE_LABELS.len() + 4);
    assert_eq!(CURVE_LABELS_V6[..3].to_vec(), CURVE_LABELS.to_vec());
    // Every new label renders; every v6 label past index 30 trips
    // the v6 trigger; the trigger agrees with the table on all 47.
    let labels: [(KeyLabel, &str); 16] = [
        (
            KeyLabel::Ec {
                curve: SafeCurve::X25519,
            },
            "x25519",
        ),
        (
            KeyLabel::Ec {
                curve: SafeCurve::X448,
            },
            "x448",
        ),
        (
            KeyLabel::Ec {
                curve: SafeCurve::Ed25519,
            },
            "ed25519",
        ),
        (
            KeyLabel::Ec {
                curve: SafeCurve::Ed448,
            },
            "ed448",
        ),
        (KeyLabel::Hkdf { value_len: 12 }, "hkdf_96"),
        (KeyLabel::Hkdf { value_len: 16 }, "hkdf_128"),
        (KeyLabel::Hkdf { value_len: 24 }, "hkdf_192"),
        (KeyLabel::Hkdf { value_len: 32 }, "hkdf_256"),
        (KeyLabel::Hkdf { value_len: 48 }, "hkdf_384"),
        (KeyLabel::Hkdf { value_len: 7 }, "hkdf_other"),
        (KeyLabel::GenericSecret { value_len: 12 }, "generic_96"),
        (KeyLabel::GenericSecret { value_len: 16 }, "generic_128"),
        (KeyLabel::GenericSecret { value_len: 24 }, "generic_192"),
        (KeyLabel::GenericSecret { value_len: 32 }, "generic_256"),
        (KeyLabel::GenericSecret { value_len: 48 }, "generic_384"),
        (KeyLabel::GenericSecret { value_len: 7 }, "generic_other"),
    ];
    for (label, expected) in labels {
        assert_eq!(metadata_label(label), expected);
        assert!(METADATA_LABELS_V6.contains(&expected));
        assert!(is_newsite_metadata_label(expected));
    }
    for label in METADATA_LABELS_V6 {
        assert_eq!(
            is_newsite_metadata_label(label),
            !METADATA_LABELS_V5.contains(&label),
            "{label}"
        );
    }
    for name in CURVE_LABELS_V6 {
        assert_eq!(
            is_newsite_curve_name(name),
            !CURVE_LABELS.contains(&name),
            "{name}"
        );
    }
}
