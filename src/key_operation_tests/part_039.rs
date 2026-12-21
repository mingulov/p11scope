
/// R2 new-site: the section version follows the content. A scene
/// whose HKDF key is created in-window (complete finite template, no
/// query) renders v7 (promotion plus inference) with the HKDF label
/// on its key row — the promotion path end to end. Keymeta §6/K5:
/// an old-vocabulary creation (AES-256) renders v7 through the
/// non-`query` source plus inference; the mechanism-free frozen
/// twins pin v6 and v1 below.
#[test]
fn key_operation_newsite_version_follows_content() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V7, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    fn commit_scene(
        request_cells: Vec<(u8, u8, u16)>,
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
            &ShapedS1 {
                request_cells,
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
        commit(1, &[&staging], &scene.model.project(), &keyuse)
    }
    let hkdf = commit_scene(vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x42), (4u8, 1u8, 48u16)]);
    assert_eq!(observations_version(&hkdf), OBSERVATIONS_VERSION_V7);
    let section = object_observations_json(&hkdf);
    assert_eq!(section["version"], 7);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "hkdf_384",
        "the key row carries the promoted HKDF label"
    );
    let established = &section["objects"][0]["established"];
    assert_eq!(established["key_type"]["value"], 0x42);
    assert_eq!(established["value_len"]["value"], 48);
    assert_eq!(section["objects"][0]["label"], "hkdf_384");
    assert_eq!(
        section["objects"][0]["queries"]["key_type"], "not_queried",
        "promotion establishes without a query"
    );
    assert_eq!(
        established["key_type"]["source"], "creation_success",
        "the promoted HKDF type carries its source"
    );
    // Old-vocabulary creation renders v7 (non-`query` sources plus
    // inference): the established block carries non-`query` sources.
    let aes = commit_scene(vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1f), (4u8, 1u8, 32u16)]);
    assert_eq!(observations_version(&aes), OBSERVATIONS_VERSION_V7);
    let promoted = object_observations_json(&aes);
    assert_eq!(promoted["version"], 7);
    assert_eq!(
        promoted["key_operations"][0]["metadata_at_use"], "aes_256",
        "the key row carries the promoted AES label"
    );
    assert_eq!(
        promoted["objects"][0]["established"]["value_len"]["source"],
        "creation_success"
    );
    // Control: a query-established AES scene renders v7 (the sign
    // infers) with four-key metadata fields; the mechanism-free
    // frozen twin pins v1 with two-key fields.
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
    let control = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&control), OBSERVATIONS_VERSION_V7);
    let section = object_observations_json(&control);
    assert_eq!(section["version"], 7);
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "aes_256",
        "the control row proves the scene is live"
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
            let keys: Vec<String> = section["objects"][0][block][field]
                .as_object()
                .expect("field object")
                .keys()
                .cloned()
                .collect();
            assert_eq!(
                keys,
                vec![
                    "reason".to_string(),
                    "source".to_string(),
                    "status".to_string(),
                    "value".to_string()
                ],
                "v7 {block}.{field} carries v6 source keys"
            );
        }
    }
}

/// Keymeta §6 Edwards/Montgomery join (controller KEYMETA-T1 rulings
/// 2026-11-16, ruling 1), end to end: a private Montgomery key
/// created with the X25519 curve label in-window renders `x25519`
/// on its object view and key row — v7 with a sign, v6 for the
/// creation/query-only twin.
#[test]
fn key_operation_newsite_montgomery_labels_end_to_end() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V7, object_observations_json, observations_version,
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
        &ShapedS1 {
            request_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x41), (6u8, 1u8, 4u16)],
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
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V7);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 7);
    assert_eq!(
        section["objects"][0]["label"], "x25519",
        "the created Montgomery view labels without a query"
    );
    assert_eq!(
        section["key_operations"][0]["metadata_at_use"], "x25519",
        "the key row carries the Montgomery label"
    );
    assert_eq!(
        section["objects"][0]["established"]["ec_params"]["value"],
        "x25519",
    );
    assert_eq!(
        section["objects"][0]["established"]["ec_params"]["source"], "creation_success",
        "the promoted curve carries its source"
    );
}

/// Keymeta §6/K5 source twin: requested blocks never carry a
/// source — on every field, at section v6, even beside promoted
/// established facts.
#[test]
fn key_operation_newsite_requested_block_sources_stay_null() {
    use crate::key_operation_projection::object_observations_json;
    use crate::key_operation_projection::producer::commit;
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
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    for field in [
        "class",
        "key_type",
        "token",
        "value_len",
        "modulus_bits",
        "ec_params",
        "parameter_set",
    ] {
        assert!(
            section["objects"][0]["requested"][field]["source"].is_null(),
            "{field}: a requested fact never carries a source"
        );
    }
}

/// Keymeta §6 trigger twin: a query-established new-site curve name
/// trips section v6 by content, with no label and no
/// `creation_success` source anywhere.
#[test]
fn key_operation_newsite_curve_name_triggers_v6_without_label() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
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
            getattr_cells: vec![(6u8, 1u8, 4u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V6);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    assert!(
        section["objects"][0]["label"].is_null(),
        "a curve without a key type never labels"
    );
    assert_eq!(
        section["objects"][0]["established"]["ec_params"]["value"],
        "x25519",
    );
    assert_eq!(
        section["objects"][0]["established"]["ec_params"]["source"],
        "query",
    );
}

/// Keymeta §6 trigger twin: requested-only new-site content trips
/// the v6 shapes (seven-key blocks with per-field source/reason).
/// Duplicating conflicting sizes promote nothing (no established
/// value, no source anywhere), but the requested 12 still counts as
/// new-site content. The conflicted sign use also partitions
/// unknown with its mechanism id, so the section rides v9.
/// V6 stays frozen: v1–v7 output without unknown detail is byte-stable.
#[test]
fn key_operation_newsite_requested_conflict_without_source() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{object_observations_json, observations_version};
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
                (1u8, 1u8, 3u16),
                (2u8, 1u8, 0x1f),
                (2u8, 1u8, 0x00),
                (4u8, 1u8, 12u16),
                (4u8, 1u8, 16u16),
            ],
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
    assert_eq!(
        observations_version(&committed),
        crate::key_operation_projection::OBSERVATIONS_VERSION_V9
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 9);
    assert_eq!(
        section["objects"][0]["requested"]["value_len"]["status"], "conflict",
        "the duplicating sizes conflict in the requested block"
    );
    assert_eq!(section["objects"][0]["requested"]["value_len"]["value"], 12,);
    for block in ["requested", "established"] {
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
            "parameter_set",
        ] {
            assert!(
                section["objects"][0][block][field]["source"].is_null(),
                "{block}.{field}: a conflict promotes no source"
            );
        }
    }
    assert!(
        section["objects"][0]["label"].is_null(),
        "a conflicted template never labels"
    );
}

/// Keymeta truncated creation templates (controller KEYMETA-T1
/// rulings 2026-11-16, ruling 2), end to end: the wire TRUNCATED
/// bit reaches promotion; the eight observed cells still promote,
/// while the unseen size stays unknown with the named truncation
/// reason in both blocks. A seen-but-never-promoted slot (TOKEN)
/// carries no reason: its unknown-ness has its own rule.
#[test]
fn key_operation_newsite_truncated_template_marks_unseen_size() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const TRUNCATED: &str = "template truncated (first 8 attributes captured)";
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
                (5u8, 1u8, 2048u16),
                (6u8, 1u8, 1u16),
                (7u8, 1u8, 2u16),
                (1u8, 1u8, 4u16),
                (2u8, 1u8, 0x1f),
            ],
            request_truncated: true,
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V6);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    let established = &section["objects"][0]["established"];
    let requested = &section["objects"][0]["requested"];
    for field in [
        "class",
        "key_type",
        "modulus_bits",
        "ec_params",
        "parameter_set",
    ] {
        assert_eq!(
            established[field]["status"], "value",
            "{field}: the observed cell still promotes"
        );
        assert_eq!(
            established[field]["source"], "creation_success",
            "{field}: the observed cell carries its source"
        );
        assert!(
            established[field]["reason"].is_null(),
            "{field}: a seen field carries no truncation reason"
        );
    }
    for (block, cells) in [("requested", requested), ("established", established)] {
        assert_eq!(
            cells["value_len"]["status"], "unknown",
            "{block}: the tail size stays unknown"
        );
        assert_eq!(
            cells["value_len"]["reason"], TRUNCATED,
            "{block}: the unseen size names the truncation"
        );
    }
    assert_eq!(
        established["token"]["status"], "unknown",
        "TOKEN still never promotes"
    );
    assert!(
        established["token"]["reason"].is_null(),
        "a seen-but-never-promoted slot carries no truncation reason"
    );
    assert!(
        section["objects"][0]["label"].is_null(),
        "an AES key without its size never labels"
    );
}

/// Keymeta truncated creation templates (controller KEYMETA-T1
/// rulings 2026-11-16, ruling 2): truncation itself is v6 content.
/// Nothing here promotes (every observed cell conflicts), labels,
/// or carries a source — the section still renders v6 so the
/// truncation reasons are never silently dropped.
#[test]
fn key_operation_newsite_truncation_alone_triggers_v6() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const TRUNCATED: &str = "template truncated (first 8 attributes captured)";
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
                (1u8, 1u8, 3u16),
                (2u8, 1u8, 0x1f),
                (2u8, 1u8, 0x00),
                (3u8, 1u8, 1u16),
                (3u8, 1u8, 0u16),
                (5u8, 1u8, 2048u16),
                (5u8, 1u8, 1024u16),
            ],
            request_truncated: true,
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(observations_version(&committed), OBSERVATIONS_VERSION_V6);
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 6);
    assert!(
        section["objects"][0]["label"].is_null(),
        "nothing labels without a promoted fact"
    );
    for block in ["requested", "established"] {
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
            "parameter_set",
        ] {
            assert!(
                section["objects"][0][block][field]["source"].is_null(),
                "{block}.{field}: nothing promotes, so no source exists"
            );
        }
    }
    for block in ["requested", "established"] {
        for field in ["value_len", "ec_params", "parameter_set"] {
            assert_eq!(
                section["objects"][0][block][field]["reason"], TRUNCATED,
                "{block}.{field}: the unseen field names the truncation"
            );
        }
        for field in ["class", "key_type", "token", "modulus_bits"] {
            assert!(
                section["objects"][0][block][field]["reason"].is_null(),
                "{block}.{field}: a seen (conflicting) field carries no reason"
            );
        }
    }
}

/// Fix round 3: a truncated template whose first-eight window holds a
/// safe-kind cell with an unclassifiable value (non-finite scalar,
/// explicit unsupported, unavailable, size-only, malformed) names its
/// own reason on that field in both blocks — never the truncation
/// reason, which is reserved for fields never seen. The tail field
/// still names the truncation.
#[test]
fn key_operation_newsite_truncated_template_marks_seen_unsupported_value() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const TRUNCATED: &str = "template truncated (first 8 attributes captured)";
    const UNSUPPORTED: &str = "template value outside approved finite set";
    for (status, value, case) in [
        (1u8, 100u16, "non-finite scalar"),
        (2u8, 0u16, "explicit unsupported"),
        (3u8, 0u16, "unavailable"),
        (4u8, 0u16, "size-only"),
        (6u8, 0u16, "malformed"),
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
            &ShapedS1 {
                request_cells: vec![
                    (1u8, 1u8, 4u16),
                    (2u8, 1u8, 0x1f),
                    (4u8, status, value),
                    (3u8, 1u8, 1u16),
                    (6u8, 1u8, 1u16),
                    (7u8, 1u8, 2u16),
                    (1u8, 1u8, 4u16),
                    (2u8, 1u8, 0x1f),
                ],
                request_truncated: true,
                ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
            },
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            observations_version(&committed),
            OBSERVATIONS_VERSION_V6,
            "{case}: truncation trips v6"
        );
        let section = object_observations_json(&committed);
        assert_eq!(section["version"], 6, "{case}: section v6");
        for block in ["requested", "established"] {
            assert_eq!(
                section["objects"][0][block]["value_len"]["status"], "unknown",
                "{case} {block}: the unclassifiable size stays unknown"
            );
            assert_eq!(
                section["objects"][0][block]["value_len"]["reason"], UNSUPPORTED,
                "{case} {block}: the seen-but-unclassifiable size names its own reason"
            );
            assert_eq!(
                section["objects"][0][block]["modulus_bits"]["status"], "unknown",
                "{case} {block}: the tail field stays unknown"
            );
            assert_eq!(
                section["objects"][0][block]["modulus_bits"]["reason"], TRUNCATED,
                "{case} {block}: the never-seen tail names the truncation"
            );
        }
        for field in ["class", "key_type", "ec_params", "parameter_set"] {
            assert_eq!(
                section["objects"][0]["established"][field]["status"], "value",
                "{case}: {field} promotes"
            );
            assert!(
                section["objects"][0]["established"][field]["reason"].is_null(),
                "{case}: {field} carries no reason"
            );
        }
    }
}

/// Fix round 3: an Edwards/Montgomery key type with an established but
/// mismatched curve stays unlabeled with its named reason on the
/// established curve field. A matching curve on an incompatible class
/// stays unlabeled with no curve reason: the curve itself is usable.
#[test]
fn key_operation_newsite_edwards_montgomery_mismatch_carries_reason() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const CURVE_REASON: &str = "curve unusable for key type";
    for (key_type, curve_code, curve_name, case) in [
        (0x40u16, 4u16, "x25519", "edwards + x25519"),
        (0x41u16, 6u16, "ed25519", "montgomery + ed25519"),
        (0x40u16, 1u16, "secp256r1", "edwards + secp256r1"),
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
            &ShapedS1 {
                request_cells: vec![
                    (1u8, 1u8, 3u16),
                    (2u8, 1u8, key_type),
                    (6u8, 1u8, curve_code),
                ],
                ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
            },
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            observations_version(&committed),
            OBSERVATIONS_VERSION_V6,
            "{case}: newsite content trips v6"
        );
        let section = object_observations_json(&committed);
        assert_eq!(section["version"], 6, "{case}: section v6");
        assert!(
            section["objects"][0]["label"].is_null(),
            "{case}: the mismatch stays unlabeled"
        );
        assert_eq!(
            section["objects"][0]["established"]["ec_params"]["value"], curve_name,
            "{case}: the curve fact is established"
        );
        assert_eq!(
            section["objects"][0]["established"]["ec_params"]["reason"], CURVE_REASON,
            "{case}: the mismatched curve names its reason"
        );
        assert!(
            section["objects"][0]["requested"]["ec_params"]["reason"].is_null(),
            "{case}: the requested curve carries no label reason"
        );
    }
    // Negative control: a matching curve on an incompatible class stays
    // unlabeled for the class, not the curve — no curve reason.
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
            request_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x40), (6u8, 1u8, 6u16)],
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    assert!(
        section["objects"][0]["label"].is_null(),
        "class-incompatible stays unlabeled"
    );
    assert!(
        section["objects"][0]["established"]["ec_params"]["reason"].is_null(),
        "a usable curve on an incompatible class carries no curve reason"
    );
}

/// Fix round 3: an Edwards/Montgomery key type with no established
/// curve stays unlabeled with its named reason on the curve field in
/// both blocks. A generic EC type with no curve carries no curve
/// reason: the rule is Edwards/Montgomery only.
#[test]
fn key_operation_newsite_edwards_montgomery_unestablished_carries_reason() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V6, object_observations_json, observations_version,
    };
    use crate::semantics_key_use::KeyUseReducer;
    const CURVE_REASON: &str = "curve unusable for key type";
    for (key_type, case) in [
        (0x40u16, "edwards without a curve"),
        (0x41u16, "montgomery without a curve"),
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
            &ShapedS1 {
                request_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, key_type)],
                ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
            },
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            observations_version(&committed),
            OBSERVATIONS_VERSION_V6,
            "{case}: creation content trips v6"
        );
        let section = object_observations_json(&committed);
        assert_eq!(section["version"], 6, "{case}: section v6");
        assert!(
            section["objects"][0]["label"].is_null(),
            "{case}: the missing curve stays unlabeled"
        );
        for block in ["requested", "established"] {
            assert_eq!(
                section["objects"][0][block]["ec_params"]["status"], "unknown",
                "{case} {block}: the curve stays unknown"
            );
            assert_eq!(
                section["objects"][0][block]["ec_params"]["reason"], CURVE_REASON,
                "{case} {block}: the unestablished curve names its reason"
            );
        }
    }
    // Negative control: a generic EC type with no curve is simply
    // absent — no Edwards/Montgomery curve reason.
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
            request_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0x03)],
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        },
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let section = object_observations_json(&committed);
    assert!(
        section["objects"][0]["label"].is_null(),
        "ec without a curve stays unlabeled"
    );
    for block in ["requested", "established"] {
        assert!(
            section["objects"][0][block]["ec_params"]["reason"].is_null(),
            "{block}: a non-Edwards/Montgomery absence carries no curve reason"
        );
    }
}
