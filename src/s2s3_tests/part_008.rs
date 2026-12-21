
// Keymeta §6/K5 source twin: invalidation clears every promoted
// source. A `C_SetAttributeValue` success invalidates the view's
// established facts, and no invalidated slot keeps pointing at its
// old proof.
#[test]
fn newsite_promoted_fields_invalidated_by_set_attributes_clear_sources() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    for kind in [
        SafeAttributeKind::Class,
        SafeAttributeKind::KeyType,
        SafeAttributeKind::ValueLen,
    ] {
        assert!(
            matches!(v.established.field(kind), FieldState::Invalidated(_)),
            "{kind:?}: the mutation invalidates the promoted fact"
        );
        assert_eq!(
            v.established.source(kind),
            None,
            "{kind:?}: an invalidated field carries no source"
        );
    }
}

// Keymeta §6/K5 source twin: a confirming query keeps the first
// establisher. The AES size promotes with `creation_success`; a
// later query agreeing on the size leaves the value — and its
// promotion source — untouched (a fact never changes source
// silently).
#[test]
fn newsite_confirming_query_keeps_first_establisher_source() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        ok().attrs(attrs(&[scalar(CKA_VALUE_LEN, 32)])),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the agreeing query keeps the promoted size"
    );
    assert_eq!(
        v.established.source(SafeAttributeKind::ValueLen),
        Some(FieldSource::CreationSuccess),
        "the agreeing query keeps the promotion source"
    );
}

// Keymeta §6 negative twin: a class-0 data object never labels. The
// finite template facts still establish (class, type, size), but no
// label joins under the data class — for a secret-key type as for
// an asymmetric type.
#[test]
fn newsite_created_data_object_stays_unlabeled() {
    for (key_type, size_selector, size, size_kind, case) in [
        (
            0x1fu16,
            CKA_VALUE_LEN,
            32u64,
            SafeAttributeKind::ValueLen,
            "data object with an AES triple",
        ),
        (
            0x00u16,
            CKA_MODULUS_BITS,
            2048u64,
            SafeAttributeKind::ModulusBits,
            "data object with an RSA triple",
        ),
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let template = attrs(&[
            scalar(CKA_CLASS, 0),
            scalar(CKA_KEY_TYPE, u64::from(key_type)),
            scalar(size_selector, size),
        ]);
        let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
        let e = h.settle(4);
        let id = created(&e, x, 0).unwrap();
        let p = h.project();
        let v = view(&p, id);
        assert_eq!(
            v.established.field(SafeAttributeKind::Class),
            scalar_field(0),
            "{case}: creation result establishes the data class"
        );
        assert_eq!(
            v.established.field(SafeAttributeKind::KeyType),
            scalar_field(key_type),
            "{case}: creation result establishes the key type"
        );
        assert_eq!(
            v.established.field(size_kind),
            scalar_field(size as u16),
            "{case}: creation result establishes the size"
        );
        assert_eq!(v.label, None, "{case}: a data object never labels");
    }
}

/// A rendered observations section must qualify downstream: feed
/// it through `scripts/qualify-key-operations.py`'s `check_section`
/// (strict shape plus the version/content gates) and require
/// acceptance. The script path resolves from the crate root, so the
/// check runs wherever the test binary runs.
fn assert_section_qualifies(rendered: &serde_json::Value) {
    run_qualifier_check(rendered, true);
}

/// The bridge is non-vacuous: the same section with its version
/// bumped to v6 (no visible v6 content) must refuse.
fn assert_bumped_v6_section_refuses(rendered: &serde_json::Value) {
    let mut bumped = rendered.clone();
    bumped["version"] = serde_json::json!(6);
    run_qualifier_check(&bumped, false);
}

fn run_qualifier_check(rendered: &serde_json::Value, expect_pass: bool) {
    const DRIVER: &str = r#"
import importlib.util
import json
import sys
spec = importlib.util.spec_from_file_location("r3_qualifier", sys.argv[2])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with open(sys.argv[1], encoding="utf-8") as stream:
    section = json.load(stream)
try:
    module.check_section(section)
except Exception as error:
    print(f"REFUSED: {error}", file=sys.stderr)
    sys.exit(1)
print("QUALIFIED")
"#;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = root.join("scripts/qualify-key-operations.py");
    assert!(
        script.is_file(),
        "the qualifier script ships with the crate: {}",
        script.display()
    );
    let dir = tempfile::tempdir().expect("qualifier scratch dir");
    let section_path = dir.path().join("section.json");
    std::fs::write(
        &section_path,
        serde_json::to_string(rendered).expect("the section serializes"),
    )
    .expect("write the section");
    let output = std::process::Command::new("python3")
        .args(["-I", "-c", DRIVER])
        .arg(&section_path)
        .arg(&script)
        .output()
        .expect("run the qualifier");
    let stderr = String::from_utf8_lossy(&output.stderr);
    if expect_pass {
        assert!(
            output.status.success(),
            "the committed section qualifies: {stderr}"
        );
    } else {
        assert!(
            !output.status.success() && stderr.contains("REFUSED"),
            "a contentless v6 section refuses: status={} stderr={stderr}",
            output.status
        );
    }
}

// A truncated creation whose established facts are all invalidated
// selects v6 from hidden state alone: the row carries only
// old-vocabulary requested values, invalidated established fields
// (no sources, no reasons) and no label — nothing the qualifier's
// visible-content rule accepts. The version must follow visible
// content: v6 with nothing v6 in it is rejected downstream.
#[test]
fn newsite_truncated_invalidated_row_is_not_contentless_v6() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V5, is_newsite_curve_name, is_newsite_metadata_label,
        object_observations_json, observations_version,
    };
    use crate::semantics_key_use::{JointStaging, KeyUseReducer};
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    // All seven safe kinds in the first eight cells (old vocabulary
    // throughout), with a conflicting ninth cell past the window.
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let projection = h.project();
    let v = view(&projection, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    for kind in [
        SafeAttributeKind::Class,
        SafeAttributeKind::KeyType,
        SafeAttributeKind::ValueLen,
        SafeAttributeKind::ModulusBits,
        SafeAttributeKind::EcParams,
        SafeAttributeKind::ParameterSet,
    ] {
        assert!(
            matches!(v.established.field(kind), FieldState::Invalidated(_)),
            "{kind:?}: the mutation invalidates the promoted fact"
        );
        assert_eq!(
            v.established.source(kind),
            None,
            "{kind:?}: an invalidated field carries no source"
        );
    }
    assert_eq!(v.label, None, "no established fact survives to label");
    // The committed section selects no v6 from the hidden truncation
    // flag alone: the version follows visible content, and this row's
    // only newer content is the parameter set, so exactly v5.
    let staging = JointStaging::select_s1_only();
    let keyuse = KeyUseReducer::new();
    let committed = commit(1, &[&staging], &projection, &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V5,
        "a row with only pqc-visible content selects exactly v5"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(
        rendered["objects"].as_array().map(Vec::len),
        Some(1),
        "the created object renders one row"
    );
    let row = &rendered["objects"][0];
    let visible = row["label"].as_str().is_some_and(is_newsite_metadata_label)
        || ["requested", "established"].iter().any(|block| {
            let block = &row[block];
            block["key_type"]["value"] == 66
                || block["value_len"]["value"] == 12
                || block["value_len"]["value"] == 48
                || block["ec_params"]["value"]
                    .as_str()
                    .is_some_and(is_newsite_curve_name)
                || [
                    "class",
                    "key_type",
                    "token",
                    "value_len",
                    "modulus_bits",
                    "ec_params",
                    "parameter_set",
                ]
                .iter()
                .any(|name| {
                    block[name]
                        .get("source")
                        .and_then(serde_json::Value::as_str)
                        == Some("creation_success")
                        || block[name]
                            .get("reason")
                            .is_some_and(|reason| !reason.is_null())
                })
        });
    assert!(
        !visible,
        "the row carries no visible v6 content: version={} row={row}",
        rendered["version"],
    );
    assert_section_qualifies(&rendered);
    assert_bumped_v6_section_refuses(&rendered);
}

// The version follows visible content: a truncated creation whose
// established facts are all invalidated renders old-vocabulary
// requested values, sourceless reasonless invalidated fields and no
// label — nothing v6 — so the committed section selects no v6 from
// the hidden truncation flag alone, and the row downstream never
// faces the v6 visible-content gate with nothing in it.
#[test]
fn newsite_truncated_invalidated_row_selects_version_by_visible_content() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V5, is_newsite_curve_name, is_newsite_metadata_label,
        object_observations_json, observations_version,
    };
    use crate::semantics_key_use::{JointStaging, KeyUseReducer};
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let projection = h.project();
    let v = view(&projection, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    assert_eq!(v.label, None, "no established fact survives to label");
    let staging = JointStaging::select_s1_only();
    let keyuse = KeyUseReducer::new();
    let committed = commit(1, &[&staging], &projection, &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V5,
        "a row with only pqc-visible content selects exactly v5"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(
        rendered["version"], OBSERVATIONS_VERSION_V5,
        "the rendered section carries the content-selected version"
    );
    let row = &rendered["objects"][0];
    let visible = row["label"].as_str().is_some_and(is_newsite_metadata_label)
        || ["requested", "established"].iter().any(|block| {
            let block = &row[block];
            block["key_type"]["value"] == 66
                || block["value_len"]["value"] == 12
                || block["value_len"]["value"] == 48
                || block["ec_params"]["value"]
                    .as_str()
                    .is_some_and(is_newsite_curve_name)
                || [
                    "class",
                    "key_type",
                    "token",
                    "value_len",
                    "modulus_bits",
                    "ec_params",
                    "parameter_set",
                ]
                .iter()
                .any(|name| {
                    block[name]
                        .get("source")
                        .and_then(serde_json::Value::as_str)
                        == Some("creation_success")
                        || block[name]
                            .get("reason")
                            .is_some_and(|reason| !reason.is_null())
                })
        });
    assert!(
        !visible,
        "the row carries no visible v6 content: version={} row={row}",
        rendered["version"],
    );
    assert_section_qualifies(&rendered);
    assert_bumped_v6_section_refuses(&rendered);
}
