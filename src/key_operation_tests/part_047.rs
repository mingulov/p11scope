
/// A later same-family mechanism rechecks its qualifier: a Montgomery
/// key used with ECDH1 then ECMQV conflicts on the second completion,
/// in both orders, while a typeless key stays inferred.
#[test]
fn keymeta_same_family_rechecks_later_mechanism() {
    for (first, second) in [(0x1050u64, 0x1052u64), (0x1052u64, 0x1050u64)] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        let receipt = KeymetaCtx::receipt(
            ids[0],
            "C_DeriveKey",
            0,
            KeyRole::BaseKey,
            Some(KeyLabel::Ec {
                curve: SafeCurve::X25519,
            }),
        );
        ctx.direct("C_DeriveKey", 7, Some(first), &[receipt], 100, None, None)
            .expect("first derive completes");
        let inferred = ctx
            .inference(ids[0].as_u64(), "derive", "base_key", "x25519")
            .expect("the derive row infers");
        assert_eq!(inferred.family.completions, 1, "first {first:#x}");
        let receipt = KeymetaCtx::receipt(
            ids[0],
            "C_DeriveKey",
            0,
            KeyRole::BaseKey,
            Some(KeyLabel::Ec {
                curve: SafeCurve::X25519,
            }),
        );
        ctx.direct("C_DeriveKey", 7, Some(second), &[receipt], 200, None, None)
            .expect("second derive completes");
        let inferred = ctx
            .inference(ids[0].as_u64(), "derive", "base_key", "x25519")
            .expect("the derive row infers");
        assert_eq!(
            inferred.family.status,
            InferredStatus::Conflicting,
            "order {first:#x} then {second:#x} conflicts"
        );
        assert_eq!(inferred.family.completions, 2);
        assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    }
    // Missing-type control: no established type, the same pair stays
    // inferred with both completions counted.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    for (mechanism, ts) in [(0x1050u64, 100u64), (0x1052u64, 200u64)] {
        let receipt = KeymetaCtx::receipt(ids[0], "C_DeriveKey", 0, KeyRole::BaseKey, None);
        ctx.direct(
            "C_DeriveKey",
            7,
            Some(mechanism),
            &[receipt],
            ts,
            None,
            None,
        )
        .expect("typeless derive completes");
    }
    let inferred = ctx
        .inference(ids[0].as_u64(), "derive", "base_key", "unknown")
        .expect("the typeless row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.completions, 2);
}

/// A frozen type-only established fact still gates family: a real
/// sealed query for class plus RSA key type, without modulus bits,
/// rows unknown yet conflicts with an ECDSA completion.
#[test]
fn keymeta_type_only_checks_family() {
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
    let query = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &query,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0x1041, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let committed = crate::key_operation_projection::producer::commit(
        1,
        &[&staging],
        &scene.model.project(),
        &keyuse,
    );
    let object = committed.objects.first().expect("one created object");
    assert_eq!(object.established.class.status, "value");
    assert_eq!(object.established.class.scalar, Some(3));
    assert_eq!(object.established.class.source, Some("query"));
    assert_eq!(object.established.key_type.status, "value");
    assert_eq!(object.established.key_type.scalar, Some(0));
    assert_eq!(object.established.key_type.source, Some("query"));
    assert_eq!(
        object.established.modulus_bits.status, "unknown",
        "no modulus bits were ever established"
    );
    assert_eq!(
        object.label, None,
        "type-only establishes no combined label"
    );
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("one sign row");
    assert_eq!(row.metadata_at_use, "unknown");
    assert_eq!(row.completed, 1);
    let inferred = row.inferred.as_ref().expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(
        inferred.family.status,
        InferredStatus::Conflicting,
        "ECDSA against established RSA type conflicts"
    );
}

/// A type-only established fact (sealed class plus RSA key type, no
/// modulus bits) rows `unknown` yet conflicts with an ECDSA terminal
/// length through the key-type gate: JSON keeps the conflicting
/// inference beside the retained type, and both text blocks count
/// the row as size-unestablished with its type established — never
/// as never-established. The typeless control (no query at all)
/// infers cleanly and keeps the DEMO-4 wording with its counts.
#[test]
fn keymeta_type_only_splits_from_typeless_in_text_and_json() {
    use crate::key_operation_projection::{ObjectObservations, ObsStatus};

    fn drive(with_type_query: bool) -> ObjectObservations {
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
        if with_type_query {
            let query = ShapedS1 {
                getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16)],
                ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
            };
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &query,
            );
        }
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_SignInit", CkRv::OK.0, 0x1041, init_capture()),
        );
        let sign = ShapedS1 {
            length_value: Some(64),
            ..ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture())
        };
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &sign,
        );
        crate::key_operation_projection::producer::commit(
            1,
            &[&staging],
            &scene.model.project(),
            &keyuse,
        )
    }

    // Type-only: the sealed query froze class plus RSA type.
    let committed = drive(true);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("one sign row");
    assert_eq!(row.metadata_at_use, "unknown");
    assert_eq!(
        (row.started, row.completed, row.failed, row.active),
        (1, 1, 0, 0)
    );
    let inferred = row.inferred.as_ref().expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.status, InferredStatus::Conflicting);
    assert_eq!(inferred.size.status, InferredStatus::Conflicting);
    let object = committed
        .objects
        .iter()
        .find(|object| object.object == row.object)
        .expect("the row's object stands");
    assert_eq!(object.established.key_type.scalar, Some(0));
    assert_eq!(object.established.key_type.source, Some("query"));
    assert_eq!(
        object.established.modulus_bits.status, "unknown",
        "no modulus bits were ever established"
    );
    assert_eq!(object.label, None, "type-only keeps no combined label");
    let section = crate::key_operation_projection::object_observations_json(&committed);
    let json_row = section["key_operations"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["category"] == "sign")
        .cloned()
        .expect("one sign row");
    assert_eq!(json_row["metadata_at_use"], "unknown");
    assert_eq!(json_row["inferred_family"]["status"], "conflicting");
    assert_eq!(json_row["inferred_family"]["value"], "ec");
    assert_eq!(json_row["inferred_size"]["status"], "conflicting");
    assert_eq!(json_row["inferred_size"]["detail"]["kind"], "ec_class");
    assert!(json_row["inferred_size"]["detail"].get("curve").is_none());
    assert_eq!(json_row["inferred_size"]["detail"]["octets"], 64);
    assert!(
        json_row.get("type_established").is_none(),
        "no wire change beside the text split: {json_row}"
    );
    let object_id = row.object;
    let mut presentation = harness_presentation();
    presentation.object_observations = committed;
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, TextVerbosity::Concise);
    assert_eq!(
        key_ops_text_block(&concise),
        vec![
            "key operations: 1 key on 1 provider; rev 1 populated; 1 session".to_string(),
            "  unidentified provider: sign 1 completed, 0 returned errors, 0 active operations (conflicting: 1)".to_string(),
            "  size unknown (key type established while observed) (1 key row)".to_string(),
        ],
        "the entire concise block splits the type-only row:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, TextVerbosity::Verbose);
    assert_eq!(
        key_ops_text_block(&verbose),
        vec![
            "key operations: 1 key on 1 provider; rev 1 populated; 1 session".to_string(),
            "  unidentified provider: sign 1 completed, 0 returned errors, 0 active operations (conflicting: 1) (i3)".to_string(),
            format!(
                "  key row i3 object {object_id} sign key (unknown): family conflicting (EC: 1); size conflicting (EC 256-bit class (from signature length) vs established key type)"
            ),
            "  size unknown (key type established while observed) (1 key row)".to_string(),
        ],
        "the entire verbose block agrees line and count:\n{verbose}"
    );

    // Typeless control: no query, so ECDSA infers cleanly and the
    // DEMO-4 wording keeps its row with exact counts.
    let committed = drive(false);
    assert_eq!(committed.status, ObsStatus::Populated);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("one sign row");
    assert_eq!(row.metadata_at_use, "unknown");
    assert_eq!(
        (row.started, row.completed, row.failed, row.active),
        (1, 1, 0, 0)
    );
    let inferred = row.inferred.as_ref().expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    let object = committed
        .objects
        .iter()
        .find(|object| object.object == row.object)
        .expect("the row's object stands");
    assert_eq!(object.label, None, "no type is guessed");
    let section = crate::key_operation_projection::object_observations_json(&committed);
    let json_row = section["key_operations"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["category"] == "sign")
        .cloned()
        .expect("one sign row");
    assert_eq!(json_row["inferred_family"]["status"], "inferred");
    assert_eq!(json_row["inferred_size"]["status"], "inferred");
    let object_id = row.object;
    let mut presentation = harness_presentation();
    presentation.object_observations = committed;
    presentation.key_sizes_requested = true;
    let concise = render_snapshot_with_verbosity(&presentation, TextVerbosity::Concise);
    assert_eq!(
        key_ops_text_block(&concise),
        vec![
            "key operations: 1 key on 1 provider; rev 1 populated; 1 session".to_string(),
            "  unidentified provider: sign 1 completed, 0 returned errors, 0 active operations (probably EC 256-bit class: 1)".to_string(),
            "  type unknown (not established while observed) (1 key row)".to_string(),
        ],
        "the control keeps the DEMO-4 line:\n{concise}"
    );
    let verbose = render_snapshot_with_verbosity(&presentation, TextVerbosity::Verbose);
    assert_eq!(
        key_ops_text_block(&verbose),
        vec![
            "key operations: 1 key on 1 provider; rev 1 populated; 1 session".to_string(),
            "  unidentified provider: sign 1 completed, 0 returned errors, 0 active operations (probably EC 256-bit class: 1) (i3)".to_string(),
            format!(
                "  key row i3 object {object_id} sign key (unknown): probably EC (from mechanism); EC 256-bit class (from signature length)"
            ),
            "  type unknown (not established while observed) (1 key row)".to_string(),
        ],
        "the control verbose block agrees:\n{verbose}"
    );
}

/// A rowless park refusal still discloses in a versioned section: with
/// no proved rows the refusal promotes the section to v9 (the refused
/// park's unwraps also partition unknown with their mechanism ids)
/// carrying the named gap, never a v1 section with a newer-only gap
/// and never PARTIAL.
#[test]
fn keymeta_rowless_park_refusal_promotes_to_v9() {
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(3);
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    let mut ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let mut receipt =
            KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
        receipt.attribution_valid = false;
        let mut c = call("C_UnwrapKey", 7, CkRv::OK.0, 100 + n as u64 * 100);
        c.mechanism = 0x2109;
        c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NONE;
        let origin = EffectOrigin::from(&c);
        let before = sink.len();
        edge.observe_joint_with_resources(
            &c,
            &origin,
            &[receipt],
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(32)),
                fresh_view: Some(view.as_u64()),
            },
            false,
            &mut sink,
        )
        .expect("replay");
        assert_eq!(sink.len(), before + 1, "unwrap {n} emits");
        let effect = sink.last().cloned().expect("effect");
        keyuse.observe_effect_from_stage(instance, &effect, Some(&mut ledger), None, None);
    }
    let evidence = keyuse.key_use_evidence();
    assert_eq!(evidence.parked_refused, 1);
    assert!(
        !evidence.partial,
        "a refused park is inference-side, never row loss"
    );
    assert!(
        keyuse.aggregates().is_empty(),
        "unproved receipts reserve no proved rows"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    assert!(
        committed.key_operations.is_empty(),
        "rowless: no proved rows to carry inference"
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 1);
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        9,
        "a v7-only gap beside unknown detail promotes its section to v9"
    );
}

/// A park refusal with proved terminals stays v7: no unknown rows
/// means no unknown detail, so the v7-only gap alone promotes the
/// section to v7 — never v1 with a v7-only gap and never PARTIAL.
#[test]
fn keymeta_proved_park_refusal_promotes_to_v7() {
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(3);
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    let mut ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let receipt = KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
        let mut c = call("C_UnwrapKey", 7, CkRv::OK.0, 100 + n as u64 * 100);
        c.mechanism = 0x2109;
        c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NONE;
        let origin = EffectOrigin::from(&c);
        let before = sink.len();
        edge.observe_joint_with_resources(
            &c,
            &origin,
            &[receipt],
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(32)),
                fresh_view: Some(view.as_u64()),
            },
            false,
            &mut sink,
        )
        .expect("replay");
        assert_eq!(sink.len(), before + 1, "unwrap {n} emits");
        let effect = sink.last().cloned().expect("effect");
        keyuse.observe_effect_from_stage(instance, &effect, Some(&mut ledger), None, None);
    }
    let evidence = keyuse.key_use_evidence();
    assert_eq!(evidence.parked_refused, 1);
    assert!(
        !evidence.partial,
        "a refused park is inference-side, never row loss"
    );
    assert_eq!(
        keyuse.aggregates().len(),
        1,
        "both unwraps share one proved bucket"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    assert!(
        committed.unknown_key_operations.is_empty(),
        "proved terminals partition no unknown rows"
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 1);
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        7,
        "a v7-only gap without unknown detail promotes its section to v7"
    );
}

/// The v7 size-detail schema is a discriminated set of closed
/// alternatives: valid RSA and wrapped-material details validate,
/// while a foreign field, a missing required field and an
/// inappropriate evidence tag do not.
#[test]
fn key_operation_schema_v7_detail_validates_closed_variants() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v7.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let detail_schema = schema_file
        .pointer("/$defs/size_detail")
        .expect("size_detail present")
        .clone();
    let validator = jsonschema::options()
        .build(&detail_schema)
        .expect("detail schema builds");
    let good_rsa = serde_json::json!({
        "kind": "rsa",
        "size_class": 2048,
        "modulus_bytes": 256,
        "evidence": "sign_output",
    });
    let good_wrapped = serde_json::json!({
        "kind": "wrapped_material",
        "material_octets": 24,
        "octets": 32,
        "evidence": "wrap_output",
        "about": "wrapped",
    });
    assert!(validator.is_valid(&good_rsa), "valid RSA detail validates");
    assert!(
        validator.is_valid(&good_wrapped),
        "valid wrapped-material detail validates"
    );
    let foreign_field = serde_json::json!({
        "kind": "rsa",
        "size_class": 2048,
        "modulus_bytes": 256,
        "evidence": "sign_output",
        "curve": "ed25519",
    });
    assert!(
        !validator.is_valid(&foreign_field),
        "an RSA detail with a foreign curve field is refused"
    );
    let missing_required = serde_json::json!({
        "kind": "rsa",
        "size_class": 2048,
        "evidence": "sign_output",
    });
    assert!(
        !validator.is_valid(&missing_required),
        "an RSA detail without modulus_bytes is refused"
    );
    let bad_evidence = serde_json::json!({
        "kind": "rsa",
        "size_class": 2048,
        "modulus_bytes": 256,
        "evidence": "decapsulate_input",
    });
    assert!(
        !validator.is_valid(&bad_evidence),
        "an RSA detail with KEM evidence is refused"
    );
    let bad_class = serde_json::json!({
        "kind": "rsa",
        "size_class": 9,
        "modulus_bytes": 256,
        "evidence": "sign_output",
    });
    assert!(
        !validator.is_valid(&bad_class),
        "an RSA detail with an arbitrary class is refused"
    );
}

/// A proved row with blank inference beside a v7-only gap: the
/// section still promotes (to v9: the refused park's unwraps also
/// partition unknown with their mechanism ids), and every proved
/// row keeps (and renders) its blank inferred blocks — the
/// snapshot, the stream rows and the row envelope share one version
/// decision.
#[test]
fn keymeta_gap_promotes_blank_row_to_v9_with_shape() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS_V7;
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(3);
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    let mut ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    // The proved row: a sign still active, no completion, hence no
    // inferred evidence either way.
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    let start = init("C_SignInit", 7, RSA_PKCS, 50);
    let origin = EffectOrigin::from(&start);
    let before = sink.len();
    edge
        .observe_joint_with_resources(
            &start,
            &origin,
            &[receipt],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("joint replay");
    assert_eq!(sink.len(), before + 1, "the sign starts");
    for effect in &sink[before..] {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut ledger), None, None);
    }
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let mut receipt =
            KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
        receipt.attribution_valid = false;
        let mut c = call("C_UnwrapKey", 7, CkRv::OK.0, 100 + n as u64 * 100);
        c.mechanism = 0x2109;
        c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NONE;
        let origin = EffectOrigin::from(&c);
        let before = sink.len();
        edge.observe_joint_with_resources(
            &c,
            &origin,
            &[receipt],
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(32)),
                fresh_view: Some(view.as_u64()),
            },
            false,
            &mut sink,
        )
        .expect("replay");
        assert_eq!(sink.len(), before + 1, "unwrap {n} emits");
        let effect = sink.last().cloned().expect("effect");
        keyuse.observe_effect_from_stage(instance, &effect, Some(&mut ledger), None, None);
    }
    let evidence = keyuse.key_use_evidence();
    assert_eq!(evidence.parked_refused, 1);
    assert!(
        !evidence.partial,
        "a refused park is inference-side, never row loss"
    );
    assert_eq!(
        keyuse.aggregates().len(),
        1,
        "the active sign holds its proved row"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    assert_eq!(committed.key_operations.len(), 1);
    let row = &committed.key_operations[0];
    assert_eq!((row.started, row.active), (1, 1));
    let inferred = row
        .inferred
        .as_ref()
        .expect("gap-driven v7 keeps blank inferred blocks");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.completions, 0);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.completions, 0);
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 1);
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        9,
        "a v7-only gap beside unknown detail promotes its section to v9"
    );
    let section = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(section["version"], 9);
    let rendered = &section["key_operations"][0];
    let mut keys: Vec<String> = rendered
        .as_object()
        .expect("row object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    let mut want: Vec<String> = KEY_ROW_KEYS_V7.iter().map(|key| key.to_string()).collect();
    want.sort();
    assert_eq!(keys, want, "gap-driven v9 rows carry all 15 keys");
    assert_eq!(rendered["inferred_family"]["status"], "unknown");
    assert_eq!(rendered["inferred_size"]["status"], "unknown");
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v9.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    // The emitted row validates against the selected (v9) schema's
    // key-row shape through its real references: full-section
    // validation needs the policy budgets limit, which the
    // capacity-1 refusal twin cannot carry, so the checker twins
    // assert the whole section instead.
    let mut row_schema = serde_json::json!({"$ref": "#/$defs/key_row"});
    row_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&row_schema)
        .expect("v9 key-row schema builds");
    assert!(
        validator.is_valid(rendered),
        "the gap-driven v9 row validates against the v9 key-row schema"
    );
}

/// Unknown-key rows keep by-number mechanism counts (v9): two
/// receipt-less NSS vendor-keygen completions plus one standard
/// decapsulate completion partition with their ids, and the section
/// promotes to v9 with all 9 unknown-row keys.
#[test]
fn unknown_rows_keep_by_number_mechanism_counts() {
    use crate::key_operation_projection::UnknownMechCount;
    use crate::key_operation_projection::contract::{UNKNOWN_MECH_ROW_KEYS, UNKNOWN_ROW_KEYS_V9};
    use crate::key_operation_projection::producer::commit;
    let mut ctx = KeymetaCtx::new();
    for ts in [100, 200] {
        assert!(
            ctx.direct(
                "C_GenerateKeyPair",
                7,
                Some(0xCE53_4380),
                &[],
                ts,
                None,
                None
            )
            .is_some(),
            "the vendor keygen emits"
        );
    }
    assert!(
        ctx.direct("C_DecapsulateKey", 7, Some(0x17), &[], 300, None, None)
            .is_some(),
        "the decapsulate emits"
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let keygen = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "generate_key_pair" && row.reason == "not_applicable")
        .expect("the keygen summary");
    assert_eq!(keygen.completed, 2);
    assert_eq!(
        keygen.mechanisms,
        vec![UnknownMechCount {
            mechanism: 0xCE53_4380,
            terminals: 2,
        }]
    );
    let decapsulate = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "decapsulate" && row.reason == "role_unavailable")
        .expect("the decapsulate summary");
    assert_eq!(decapsulate.completed, 1);
    assert_eq!(
        decapsulate.mechanisms,
        vec![UnknownMechCount {
            mechanism: 0x17,
            terminals: 1,
        }]
    );
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        9,
        "unknown-row mechanism detail promotes its section to v9"
    );
    let section = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(section["version"], 9);
    let mut want: Vec<String> = UNKNOWN_ROW_KEYS_V9
        .iter()
        .map(|key| key.to_string())
        .collect();
    want.sort();
    let mut want_mech: Vec<String> = UNKNOWN_MECH_ROW_KEYS
        .iter()
        .map(|key| key.to_string())
        .collect();
    want_mech.sort();
    for rendered in section["unknown_key_operations"].as_array().unwrap() {
        let mut keys: Vec<String> = rendered
            .as_object()
            .expect("row object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        assert_eq!(keys, want, "v9 unknown rows carry all 9 keys");
        for entry in rendered["mechanisms"].as_array().unwrap() {
            let mut entry_keys: Vec<String> = entry
                .as_object()
                .expect("entry object")
                .keys()
                .cloned()
                .collect();
            entry_keys.sort();
            assert_eq!(entry_keys, want_mech, "mechanism entries carry 2 keys");
        }
    }
    let keygen_json = section["unknown_key_operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["category"] == "generate_key_pair")
        .expect("the keygen JSON row");
    assert_eq!(keygen_json["mechanisms"][0]["mechanism"], 0xCE53_4380u64);
    assert_eq!(keygen_json["mechanisms"][0]["terminals"], 2);
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v9.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut row_schema = serde_json::json!({"$ref": "#/$defs/unknown_row"});
    row_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&row_schema)
        .expect("v9 unknown-row schema builds");
    for rendered in section["unknown_key_operations"].as_array().unwrap() {
        assert!(
            validator.is_valid(rendered),
            "unknown rows validate against the v9 unknown-row schema"
        );
    }
}
