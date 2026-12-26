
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
    use crate::key_operation_projection::{object_observations_json};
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
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 9);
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
/// proved row; the decapsulate twin (class 3) rows
/// (`decapsulate`, `decapsulation_key`, `ml_kem_768`).
#[test]
fn key_operation_kem_labelled_input_rows_proved() {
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
/// query carries source `query`, distinct from promoted facts.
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
    assert_eq!(section["version"], 9);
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

/// R2 new-site: the schema file mirrors the contract tables: the metadata
/// enum with the new curve, HKDF and generic-secret labels, the key-type
/// enum with CKK_HKDF (66), the value-len enum with 12/48 and the curve
/// enum with the four Montgomery/Edwards names. Every new `KeyLabel`
/// renders its label.
#[test]
fn key_operation_schema_pins_newsite_metadata_contract() {
    use crate::key_operation_projection::contract::{CURVE_LABELS, FIELD_KEYS, METADATA_LABELS};
    use crate::semantics_key_use::metadata_label;
    use crate::semantics_objects::KeyLabel;
    use p11scope_ebpf_common::object_policy::SafeCurve;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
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
    assert_eq!(schema["properties"]["version"]["const"], 9);
    assert_eq!(
        required("/$defs/metadata_label/enum"),
        sorted(
            METADATA_LABELS
                .iter()
                .map(|label| label.to_string())
                .collect()
        )
    );
    assert_eq!(
        numbers("/$defs/metadata_field_key_type/properties/value/enum"),
        vec![0, 1, 2, 3, 4, 16, 31, 64, 65, 66, 73, 74, 75],
        "key-type enum carries CKK_HKDF"
    );
    assert_eq!(
        numbers("/$defs/metadata_field_value_len/properties/value/enum"),
        vec![12, 16, 24, 32, 48],
        "value-len enum carries 12/48"
    );
    assert_eq!(
        names("/$defs/metadata_field_curve/properties/value/enum"),
        sorted(
            CURVE_LABELS
                .iter()
                .map(|name| name.to_string())
                .collect()
        )
    );
    // Keymeta §6/K5: every metadata field carries the per-field `source`
    // and `reason` keys beside status/value; the reason names why an
    // unseen field stays unknown (null everywhere else).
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
            sorted(FIELD_KEYS.iter().map(|key| key.to_string()).collect()),
            "{def}: fields require status, value, source and reason"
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
    // Every new label renders.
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
        assert!(METADATA_LABELS.contains(&expected));
    }
}
