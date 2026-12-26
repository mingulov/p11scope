
/// A mechanism-only section keeps blank inferred blocks on proved
/// rows: they still render all 15 keys.
#[test]
fn mechanism_only_section_keeps_proved_row_inferred_keys() {
    use crate::key_operation_projection::contract::KEY_ROW_KEYS;
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    // Proved but blank: a receipt-bound start with no completion, so
    // no inferred content either way.
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 50);
    // Unknown detail without any inferred content.
    assert!(
        ctx.direct(
            "C_GenerateKeyPair",
            7,
            Some(0xCE53_4380),
            &[],
            100,
            None,
            None
        )
        .is_some(),
        "the vendor keygen emits"
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    assert_eq!(committed.key_operations.len(), 1);
    let row = &committed.key_operations[0];
    let inferred = &row.inferred;
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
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
    let mut want: Vec<String> = KEY_ROW_KEYS.iter().map(|key| key.to_string()).collect();
    want.sort();
    assert_eq!(keys, want, "mechanism-only rows carry all 15 keys");
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut row_schema = serde_json::json!({"$ref": "#/$defs/key_row"});
    row_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&row_schema)
        .expect("key-row schema builds");
    assert!(
        validator.is_valid(rendered),
        "the mechanism-only row validates against the key-row schema"
    );
}

/// Mechanism-less unknown terminals keep no detail entry: row counters
/// stay exact with an empty breakdown.
#[test]
fn unknown_rows_without_mechanisms_keep_an_empty_breakdown() {
    use crate::key_operation_projection::contract::{UNKNOWN_ROW_KEYS};
    use crate::key_operation_projection::producer::commit;
    let mut ctx = KeymetaCtx::new();
    assert!(
        ctx.direct("C_GenerateKeyPair", 7, None, &[], 100, None, None)
            .is_some(),
        "the mechanism-less keygen emits"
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
    assert_eq!(keygen.completed, 1);
    assert!(
        keygen.mechanisms.is_empty(),
        "no id observed, no detail entry"
    );
    let section = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(section["version"], 9);
    let mut want: Vec<String> = UNKNOWN_ROW_KEYS.iter().map(|key| key.to_string()).collect();
    want.sort();
    for rendered in section["unknown_key_operations"].as_array().unwrap() {
        let mut keys: Vec<String> = rendered
            .as_object()
            .expect("row object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        assert_eq!(keys, want, "unknown rows carry all 9 keys");
    }
}

/// Past the unknown-mechanism detail budget, refused detail counts
/// the named gap while row counters stay exact.
#[test]
fn unknown_mechanism_overflow_refuses_with_named_gap() {
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::MAX_UNKNOWN_MECHANISMS_PER_BUCKET;
    let mut ctx = KeymetaCtx::new();
    let total = MAX_UNKNOWN_MECHANISMS_PER_BUCKET + 6;
    for (n, id) in (0x10000u64..).take(total).enumerate() {
        assert!(
            ctx.direct(
                "C_GenerateKeyPair",
                7,
                Some(id),
                &[],
                100 + n as u64,
                None,
                None
            )
            .is_some(),
            "direct {n} emits"
        );
    }
    assert_eq!(
        ctx.keyuse.key_use_evidence().unknown_mechanism_refused,
        6,
        "the past-cap terminals refuse"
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
    assert_eq!(keygen.completed, total as u64, "row counters stay exact");
    assert_eq!(
        keygen.mechanisms.len(),
        MAX_UNKNOWN_MECHANISMS_PER_BUCKET,
        "detail keeps the first 8 ids"
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "unknown_mechanism_rows_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 6);
}

/// Preserved unknown detail merges across the loss boundary: the
/// absorbed reducer's (bucket, id) pairs join the survivor's.
#[test]
fn unknown_mechanism_detail_merges_across_preservation() {
    use crate::key_operation_projection::producer::commit;
    let mut main = KeymetaCtx::new();
    let mut other = KeymetaCtx::new();
    assert!(
        main.direct(
            "C_GenerateKeyPair",
            7,
            Some(0xCE53_4380),
            &[],
            100,
            None,
            None
        )
        .is_some()
    );
    assert!(
        other
            .direct("C_GenerateKeyPair", 7, Some(0x17), &[], 100, None, None)
            .is_some()
    );
    let preserved = std::mem::replace(&mut other.keyuse, KeyUseReducer::new());
    main.keyuse.absorb_preserved(preserved);
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &main.keyuse);
    let keygen = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "generate_key_pair" && row.reason == "not_applicable")
        .expect("the keygen summary");
    assert_eq!(keygen.completed, 2);
    assert_eq!(
        keygen
            .mechanisms
            .iter()
            .map(|entry| (entry.mechanism, entry.terminals))
            .collect::<Vec<_>>(),
        vec![(0x17, 1), (0xCE53_4380, 1)],
        "both pairs survive, sorted by id"
    );
}

/// Past the unknown-mechanism detail budget, merged detail refuses
/// by full pair terminals: two absorbed pairs carrying 3 terminals
/// join the named gap while row counters stay exact.
#[test]
fn unknown_mechanism_merge_overflow_refuses_with_named_gap() {
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::MAX_UNKNOWN_MECHANISMS_PER_BUCKET;
    let mut main = KeymetaCtx::new();
    for (n, id) in (0x10000u64..)
        .take(MAX_UNKNOWN_MECHANISMS_PER_BUCKET)
        .enumerate()
    {
        assert!(
            main.direct(
                "C_GenerateKeyPair",
                7,
                Some(id),
                &[],
                100 + n as u64,
                None,
                None
            )
            .is_some(),
            "direct {n} emits"
        );
    }
    let mut other = KeymetaCtx::new();
    for (n, id) in [0x20000u64, 0x20000, 0x20001].into_iter().enumerate() {
        assert!(
            other
                .direct(
                    "C_GenerateKeyPair",
                    7,
                    Some(id),
                    &[],
                    200 + n as u64,
                    None,
                    None
                )
                .is_some(),
            "absorbed direct {n} emits"
        );
    }
    let preserved = std::mem::replace(&mut other.keyuse, KeyUseReducer::new());
    main.keyuse.absorb_preserved(preserved);
    assert_eq!(
        main.keyuse.key_use_evidence().unknown_mechanism_refused,
        3,
        "the absorbed pairs refuse by full terminals, not by pair count"
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &main.keyuse);
    let keygen = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "generate_key_pair" && row.reason == "not_applicable")
        .expect("the keygen summary");
    assert_eq!(
        keygen.completed,
        MAX_UNKNOWN_MECHANISMS_PER_BUCKET as u64 + 3,
        "row counters stay exact"
    );
    assert_eq!(
        keygen.mechanisms.len(),
        MAX_UNKNOWN_MECHANISMS_PER_BUCKET,
        "detail keeps the first 8 ids"
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "unknown_mechanism_rows_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 3);
}

/// The schema pins the unknown-row and mechanism-entry keys and the two
/// gaps that go with them.
#[test]
fn key_operation_schema_pins_unknown_mechanism_keys() {
    use crate::key_operation_projection::contract::{UNKNOWN_MECH_ROW_KEYS, UNKNOWN_ROW_KEYS};
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let load = |name: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(root.join(name)).unwrap()).unwrap()
    };
    let schema: serde_json::Value =
        load("docs/schema/inventory-v1-object-observations.schema.json");
    let sorted = |values: Vec<String>| -> Vec<String> {
        let mut owned = values;
        owned.sort();
        owned
    };
    let table =
        |keys: &[&str]| -> Vec<String> { sorted(keys.iter().map(|key| key.to_string()).collect()) };
    let required = |doc: &serde_json::Value, pointer: &str| -> Vec<String> {
        sorted(
            doc.pointer(pointer)
                .expect("pointer present")
                .as_array()
                .expect("array")
                .iter()
                .map(|key| key.as_str().unwrap().to_string())
                .collect(),
        )
    };
    let names = |doc: &serde_json::Value, pointer: &str| -> Vec<String> {
        sorted(
            doc.pointer(pointer)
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
        required(&schema, "/$defs/unknown_row/required"),
        table(&UNKNOWN_ROW_KEYS),
        "unknown rows require all 9 keys"
    );
    assert_eq!(
        required(&schema, "/$defs/unknown_mechanism/required"),
        table(&UNKNOWN_MECH_ROW_KEYS),
        "mechanism entries require both keys"
    );
    assert_eq!(
        schema["$defs"]["unknown_row"]["properties"]["mechanisms"]["maxItems"], 8,
        "at most 8 detail entries per unknown row"
    );
    let gaps = names(&schema, "/$defs/gap_reason/enum");
    for gap in ["same_thread_nested", "unknown_mechanism_rows_refused"] {
        assert!(gaps.contains(&gap.to_string()), "{gap} is a named gap");
    }
}

/// Repeat AES-KW wraps of one proved view count distinct wrapped
/// sizes exactly past the retention cap: the first two stay pinned
/// with their evidence tags and repeats never recount.
#[test]
fn keymeta_wrapped_further_stays_distinct_past_cap() {
    use crate::keymeta::AES_KW_ID;
    use crate::semantics_key_use::{SizeInput, SizeState};
    let mut state = SizeState::default();
    let mut lengths: Vec<u64> = (24u64..=552u64).step_by(8).collect();
    lengths.push(552);
    lengths.push(552);
    assert_eq!(lengths.len(), 69, "67 distinct plus two repeats");
    for length in lengths {
        state.accumulate_size(
            None,
            None,
            Some(AES_KW_ID),
            Some(EvidenceTag::WrapOutput),
            SizeInput::Value(length),
        );
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.completions, 69);
    assert_eq!(
        state.detail.as_ref(),
        Some(&(
            SizeDetail::WrappedMaterial {
                material_octets: 16,
                octets: 24,
            },
            EvidenceTag::WrapOutput,
        )),
        "the first wrap stays pinned with its tag"
    );
    assert_eq!(
        state.conflict_detail.as_ref(),
        Some(&(
            SizeDetail::WrappedMaterial {
                material_octets: 24,
                octets: 32,
            },
            EvidenceTag::WrapOutput,
        )),
        "the second wrap stays pinned with its tag"
    );
    assert_eq!(
        state.further, 65,
        "65 additional distinct values, repeats never recount"
    );
}

/// A legacy CKK_EC key with an established X25519 curve freezes both
/// the raw type and the combined label (the production shape); the
/// combined label keeps governing compatibility, so an ECDSA
/// completion conflicts on family and size together.
#[test]
fn keymeta_legacy_combined_label_conflicts_family_and_size() {
    const ECDSA: u64 = 0x1041;
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let mut receipt = KeymetaCtx::receipt(
        ids[0],
        "C_SignInit",
        0,
        KeyRole::OperationKey,
        Some(KeyLabel::Ec {
            curve: SafeCurve::X25519,
        }),
    );
    receipt.key_type = Some(0x03);
    let id = ctx.start("C_SignInit", 7, Some(ECDSA), &[receipt], 100);
    let end = ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    assert_eq!(ended(&end).0, id);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "x25519")
        .expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(
        inferred.family.status,
        InferredStatus::Conflicting,
        "ECDSA on a Montgomery-labeled key conflicts"
    );
    // The conflicting size stays the length-only class: no curve
    // is inferred from the 64-octet shape, and the Montgomery label
    // never fills one.
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Ec {
            curve: None,
            octets: 64,
        })
    );
    assert_eq!(
        inferred.size.status,
        InferredStatus::Conflicting,
        "the size gate agrees with the family gate"
    );
}

/// An ECDSA completion on a Secp256r1-labeled key publishes the
/// established curve beside the standing label; the same length on
/// an unlabeled key publishes the size class only.
#[test]
fn keymeta_ecdsa_fill_needs_its_established_curve() {
    const ECDSA: u64 = 0x1041;
    // Labeled: the 64-octet class fills p256 from the label.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_SignInit",
        0,
        KeyRole::OperationKey,
        Some(KeyLabel::Ec {
            curve: SafeCurve::Secp256r1,
        }),
    );
    ctx.start("C_SignInit", 7, Some(ECDSA), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "ec_p256")
        .expect("the sign row infers");
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Ec {
            curve: Some("p256"),
            octets: 64,
        })
    );
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    // Unlabeled: the same length publishes the class only.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(ECDSA), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Ec {
            curve: None,
            octets: 64,
        })
    );
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
}

/// The shared size-detail specimens run through both slots: every valid
/// specimen validates in `detail` and `conflict_detail`, every refused
/// specimen (including crossed curve/width pairs) is refused in both,
/// through the real `inferred_size` reference.
#[test]
fn key_operation_schema_detail_slots_share_specimens_with_checker() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let specimens: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/fixtures/key-operations/size-detail-specimens.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut slot_schema = serde_json::json!({"$ref": "#/$defs/inferred_size"});
    slot_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&slot_schema)
        .expect("inferred-size schema builds");
    let valid = specimens["valid"].as_object().expect("valid table");
    let refused = specimens["refused"].as_object().expect("refused table");
    assert!(
        valid.len() >= 2 && refused.len() >= 6,
        "the shared table carries both valid details and all six refusals"
    );
    let first_valid = valid.values().next().expect("a valid detail");
    for (name, detail) in valid {
        let block = serde_json::json!({
            "status": "inferred",
            "detail": detail,
            "completions": 1,
        });
        assert!(
            validator.is_valid(&block),
            "valid {name} validates in detail"
        );
        let block = serde_json::json!({
            "status": "conflicting",
            "detail": first_valid,
            "completions": 2,
            "conflict_detail": detail,
        });
        assert!(
            validator.is_valid(&block),
            "valid {name} validates in conflict_detail"
        );
    }
    for (name, detail) in refused {
        let block = serde_json::json!({
            "status": "inferred",
            "detail": detail,
            "completions": 1,
        });
        assert!(
            !validator.is_valid(&block),
            "refused {name} is refused in detail"
        );
        let block = serde_json::json!({
            "status": "conflicting",
            "detail": first_valid,
            "completions": 2,
            "conflict_detail": detail,
        });
        assert!(
            !validator.is_valid(&block),
            "refused {name} is refused in conflict_detail"
        );
    }
}

/// The shared size-detail table pins every crossed EC
/// curve/width pair: all six off-diagonal combinations sit in
/// `refused`, so the schema and the command-line checker twin refuse
/// each single-curve widening through both
/// detail slots.
#[test]
fn key_operation_size_specimens_pin_all_crossed_curve_widths() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let specimens: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/fixtures/key-operations/size-detail-specimens.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let refused = specimens["refused"].as_object().expect("refused table");
    let pairs = [("p256", 64), ("p384", 96), ("p521", 132)];
    for (curve, _) in &pairs {
        for (_, octets) in &pairs {
            let crossed = pairs
                .iter()
                .all(|(valid_curve, valid_octets)| valid_curve != curve || valid_octets != octets);
            if !crossed {
                continue;
            }
            assert!(
                refused.values().any(|detail| {
                    detail["kind"] == "ec"
                        && detail["curve"] == *curve
                        && detail["octets"] == *octets
                }),
                "crossed {curve}/{octets} sits in the refused table"
            );
        }
    }
}

/// Deliberate schema/checker divergence on numeric spellings: Draft
/// 2020-12 treats mathematically-integral floats as integers, so the
/// schema accepts 257.0/24.0 where the command-line checker demands
/// integer tokens (pinned checker-side). Producer output uses
/// integer tokens, so the checker's rule never refuses producer
/// output.
#[test]
fn key_operation_schema_detail_accepts_mathematical_integers() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut slot_schema = serde_json::json!({"$ref": "#/$defs/inferred_size"});
    slot_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&slot_schema)
        .expect("inferred-size schema builds");
    for (name, detail) in [
        (
            "rsa_nonstandard",
            serde_json::json!({
                "kind": "rsa_nonstandard",
                "modulus_bytes": 257.0,
                "evidence": "sign_output",
            }),
        ),
        (
            "wrapped",
            serde_json::json!({
                "kind": "wrapped_material",
                "material_octets": 24.0,
                "octets": 32.0,
                "evidence": "wrap_output",
                "about": "wrapped",
            }),
        ),
    ] {
        let block = serde_json::json!({
            "status": "inferred",
            "detail": detail,
            "completions": 1,
        });
        assert!(
            validator.is_valid(&block),
            "{name}: the schema accepts integral floats"
        );
    }
}

/// Absorb-twin for the incarnation-mint flow: an absorbable
/// (post-collection) fault absorbs (typed, counted) instead of voiding.
/// The staged doom still lands on the same seal (typed doom gap), and
/// with no fence anywhere the dead binding rebinds itself — no fresh
/// incarnation mints — while fresh bindings bind.
#[test]
fn key_operation_absorbable_fault_counts_absorb_without_minting() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = JointScene::new();
    let doom_get = ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0);
    let admitted = admit_call_input(&mut scene, &doom_get);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("doom admission attests");
    let doom_begin = scene
        .paired_begins
        .remove(&admitted.h0_ordinal())
        .expect("paired BEGIN");
    scene.ingest(&doom_begin);
    scene.ingest_ordinary(ordinary_for(&doom_begin, CkRv::SESSION_HANDLE_INVALID.0));
    let record =
        decode_journal_record(&doom_begin, &scene.descriptors).expect("paired BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("BEGIN input")
    };
    let abandon = abandon_bytes(
        scene.thread,
        native.sequence(),
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    );
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let voids_before = scene.adapter.joint_void_diagnosis();
    let waited = scene.seal_with_fault(7, 8);
    let voids_after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        voids_after.audit_fault_absorbed_reread,
        voids_before.audit_fault_absorbed_reread + 1,
        "the post-collection move absorbs as a reread"
    );
    assert_eq!(
        voids_after.void_audit, voids_before.void_audit,
        "absorbing voids nothing"
    );
    // The claimed abandonment dooms on the first seal: absorb, then doom.
    assert_eq!(
        waited.expect_err("the fault seal dooms").gap,
        JournalGap::DomainTainted,
        "the staged doom lands typed and fenceless"
    );
    assert_eq!(
        scene.adapter.voided_through_for_test(),
        0,
        "no void advances the global cut"
    );
    // The dead fenceless binding rebinds itself: no fence mints nothing.
    let readmit = scene.fixture.admit_function("C_CreateObject");
    let rebind = scene
        .adapter
        .attest_key(&readmit)
        .expect("the dead binding still attests");
    assert_eq!(rebind, proof, "no fence mints no incarnation");
    // A fresh binding binds: the adapter is not stuck.
    let mut foreign = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    });
    scene
        .adapter
        .attest_key(&foreign.admit_function("C_CreateObject"))
        .expect("a fresh binding binds after the absorb");
}
