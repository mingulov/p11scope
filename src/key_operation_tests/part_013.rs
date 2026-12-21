
/// H9-§3: the frozen contract. Rendered sections carry exactly the
/// frozen keys and enums (pinned key-for-key against the schema file
/// and the golden); row equations, sort orders and the no-started
/// unknown rule hold; every vocabulary map is exhaustive; the
/// status matrix, stale publication, sink failure, full-budget
/// terminals and deferred delivery behave exactly.
#[test]
fn key_operation_schema_contract() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::key_operation_projection::contract::*;
    use crate::key_operation_projection::producer::{gap_label, metadata_field, query_label};
    use crate::semantics_edge::KeyRole;
    use crate::semantics_key_use::{
        UNKNOWN_BUCKETS, UNKNOWN_CATEGORIES, UNKNOWN_REASONS as REDUCER_REASONS, metadata_label,
        role_label,
    };
    use crate::semantics_key_use::{binds_keys, unbound_reason_for, unit_for};
    use crate::semantics_objects::{FieldState, FieldValue, KeyLabel, QueryStatus};

    // ---- Frozen tables mirror the schema file key-for-key. ----
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let defs = &schema["$defs"];
    let required = |pointer: &str| -> Vec<String> {
        let mut keys: Vec<String> = schema
            .pointer(pointer)
            .unwrap_or(&serde_json::Value::Null)
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|key| key.as_str().unwrap().to_string())
            .collect();
        keys.sort();
        keys
    };
    let table = |keys: &[&str]| -> Vec<String> {
        let mut owned: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
        owned.sort();
        owned
    };
    assert_eq!(required("/required"), table(&SECTION_KEYS), "section keys");
    assert_eq!(
        required("/$defs/session_row/required"),
        table(&SESSION_ROW_KEYS)
    );
    assert_eq!(
        required("/$defs/object_row/required"),
        table(&OBJECT_ROW_KEYS)
    );
    assert_eq!(required("/$defs/key_row/required"), table(&KEY_ROW_KEYS));
    assert_eq!(
        required("/$defs/unknown_row/required"),
        table(&UNKNOWN_ROW_KEYS)
    );
    assert_eq!(required("/$defs/gap_row/required"), table(&GAP_ROW_KEYS));
    assert_eq!(
        required("/properties/budgets/required"),
        table(&BUDGET_KEYS)
    );
    assert_eq!(required("/properties/gaps/required"), table(&GAP_KEYS));
    assert_eq!(
        required("/$defs/row_budget/required"),
        table(&ROW_BUDGET_KEYS)
    );
    assert_eq!(
        required("/$defs/metadata_block/required"),
        table(&METADATA_KEYS)
    );
    let enums = |pointer: &str| -> Vec<String> {
        let mut values: Vec<String> = schema
            .pointer(pointer)
            .unwrap_or(&serde_json::Value::Null)
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect();
        values.sort();
        values
    };
    assert_eq!(enums("/properties/status/enum"), table(&STATUS_LABELS));
    assert_eq!(
        enums("/properties/reason/enum"),
        table(&crate::key_operation_projection::REASON_LABELS)
    );
    assert_eq!(enums("/$defs/category/enum"), table(&CATEGORY_LABELS));
    // The reducer's fixed-summary vocabulary mirrors the frozen
    // contract tables exactly (same sets, same order): admission
    // and publication index the same buckets.
    assert_eq!(UNKNOWN_CATEGORIES.as_slice(), CATEGORY_LABELS.as_slice());
    assert_eq!(REDUCER_REASONS.as_slice(), UNKNOWN_REASONS.as_slice());
    assert_eq!(UNKNOWN_BUCKETS, 23 * 7);
    assert_eq!(enums("/$defs/role/enum"), table(&ROLE_LABELS));
    assert!(
        ROLE_LABELS.contains(&crate::key_operation_projection::SECONDARY_ROLE),
        "the secondary tally exclusion stays frozen vocabulary"
    );
    assert_eq!(enums("/$defs/unit/enum"), table(&UNIT_LABELS));
    assert_eq!(enums("/$defs/metadata_label/enum"), table(&METADATA_LABELS));
    // The frozen v1 file predates the v9-only same-thread-nested
    // reason (versions 1-7 never carry it): v1 carries the six
    // ordinary unknown reasons and the 52 pre-nested gap reasons,
    // while the contract tables carry the full producer
    // vocabularies (seven and 53). The v9 schema file pins the full
    // sets (`key_operation_schema_v9_pins_same_thread_nested_reason`).
    let mut v1_unknown: Vec<String> = table(&UNKNOWN_REASONS);
    v1_unknown.retain(|reason| reason != crate::semantics_key_use::SAME_THREAD_NESTED_REASON);
    assert_eq!(
        enums("/$defs/unknown_reason/enum"),
        v1_unknown,
        "v1 stays frozen without the v9-only reason"
    );
    let mut v1_gaps: Vec<String> = table(&GAP_REASONS);
    v1_gaps.retain(|reason| reason != crate::semantics_key_use::SAME_THREAD_NESTED_REASON);
    assert_eq!(
        enums("/$defs/gap_reason/enum"),
        v1_gaps,
        "v1 stays frozen without the v9-only gap"
    );
    assert_eq!(enums("/$defs/query_status/enum"), table(&QUERY_STATUSES));
    assert_eq!(
        defs["row_budget"]["properties"]["limit"],
        serde_json::json!({"const": 65536})
    );
    assert_eq!(
        enums("/$defs/session_row/properties/origin/enum"),
        table(&SESSION_ORIGINS)
    );
    assert_eq!(
        enums("/$defs/session_row/properties/status/enum"),
        table(&SESSION_STATUSES)
    );
    assert_eq!(
        enums("/$defs/object_row/properties/origin/enum"),
        table(&OBJECT_ORIGINS)
    );
    assert_eq!(
        enums("/$defs/object_row/properties/creation/enum"),
        table(&CREATION_LABELS)
    );

    // ---- The golden carries exactly the frozen keys. ----
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("tests/fixtures/key-operations/object-observations.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let keys_of = |value: &serde_json::Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys_of(&golden),
        table(&SECTION_KEYS),
        "golden section keys"
    );
    for row in golden["sessions"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&SESSION_ROW_KEYS));
    }
    for row in golden["objects"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&OBJECT_ROW_KEYS));
        assert_eq!(keys_of(&row["requested"]), table(&METADATA_KEYS));
        assert_eq!(keys_of(&row["established"]), table(&METADATA_KEYS));
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
        ] {
            assert_eq!(keys_of(&row["requested"][field]), table(&FIELD_KEYS));
            assert_eq!(keys_of(&row["established"][field]), table(&FIELD_KEYS));
        }
        assert_eq!(keys_of(&row["queries"]), table(&METADATA_KEYS));
        if !row["birth"].is_null() {
            assert_eq!(keys_of(&row["birth"]), table(&BIRTH_KEYS));
        }
    }
    for row in golden["key_operations"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&KEY_ROW_KEYS));
    }
    for row in golden["unknown_key_operations"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&UNKNOWN_ROW_KEYS));
    }
    assert_eq!(keys_of(&golden["gaps"]), table(&GAP_KEYS));
    for row in golden["gaps"]["rows"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&GAP_ROW_KEYS));
    }
    assert_eq!(keys_of(&golden["budgets"]), table(&BUDGET_KEYS));
    assert_eq!(
        keys_of(&golden["budgets"]["key_rows"]),
        table(&ROW_BUDGET_KEYS)
    );
    assert_eq!(
        keys_of(&golden["budgets"]["object_rows"]),
        table(&ROW_BUDGET_KEYS)
    );
    assert_eq!(
        keys_of(&golden["budgets"]["unknown_rows"]),
        table(&UNKNOWN_BUDGET_KEYS)
    );

    // ---- Every vocabulary map is exhaustive over its source. ----
    let gaps = [
        crate::semantics_objects::ObjectGap::BootstrapUnproven,
        crate::semantics_objects::ObjectGap::BootstrapRefused,
        crate::semantics_objects::ObjectGap::PrefixContradiction,
        crate::semantics_objects::ObjectGap::StalePrefix,
        crate::semantics_objects::ObjectGap::ClosedFrontier,
        crate::semantics_objects::ObjectGap::DuplicateCall,
        crate::semantics_objects::ObjectGap::DuplicateCompletion,
        crate::semantics_objects::ObjectGap::StaleToken,
        crate::semantics_objects::ObjectGap::FencedCompletion,
        crate::semantics_objects::ObjectGap::MalformedFact,
        crate::semantics_objects::ObjectGap::UnsupportedFunction,
        crate::semantics_objects::ObjectGap::DomainEnded,
        crate::semantics_objects::ObjectGap::ResultProtocolUnavailable,
        crate::semantics_objects::ObjectGap::PendingResultUnavailable,
        crate::semantics_objects::ObjectGap::OutputUnreadable,
        crate::semantics_objects::ObjectGap::PairDuplicate,
        crate::semantics_objects::ObjectGap::NullMechanismCancel,
        crate::semantics_objects::ObjectGap::SameSessionOverlap,
        crate::semantics_objects::ObjectGap::SameThreadNested,
        crate::semantics_objects::ObjectGap::OverlapUncertain,
        crate::semantics_objects::ObjectGap::OutputCollision,
        crate::semantics_objects::ObjectGap::StaleOrigin,
        crate::semantics_objects::ObjectGap::DependencyBroken,
        crate::semantics_objects::ObjectGap::UnprovenInput,
        crate::semantics_objects::ObjectGap::UnprovenSession,
        crate::semantics_objects::ObjectGap::MetadataUncertain,
        crate::semantics_objects::ObjectGap::DestroyAlias,
        crate::semantics_objects::ObjectGap::CloseUncertain,
        crate::semantics_objects::ObjectGap::CloseAllUncertain,
        crate::semantics_objects::ObjectGap::LogoutUncertain,
        crate::semantics_objects::ObjectGap::SessionClosed,
        crate::semantics_objects::ObjectGap::InvalidHandle,
        crate::semantics_objects::ObjectGap::AmbiguousOutcome,
        crate::semantics_objects::ObjectGap::SessionContradiction,
        crate::semantics_objects::ObjectGap::HandleReuse,
        crate::semantics_objects::ObjectGap::Finalize,
        crate::semantics_objects::ObjectGap::TokenReset,
        crate::semantics_objects::ObjectGap::Exec,
        crate::semantics_objects::ObjectGap::Fork,
        crate::semantics_objects::ObjectGap::Unload,
        crate::semantics_objects::ObjectGap::Loss,
        crate::semantics_objects::ObjectGap::PendingCapacity,
        crate::semantics_objects::ObjectGap::SessionCapacity,
        crate::semantics_objects::ObjectGap::ObjectCapacity,
        crate::semantics_objects::ObjectGap::InstanceCapacity,
        crate::semantics_objects::ObjectGap::IdExhausted,
        crate::semantics_objects::ObjectGap::DeviceLoss,
        crate::semantics_objects::ObjectGap::UnseenFinalize,
        crate::semantics_objects::ObjectGap::InconsistentMechanism,
        crate::semantics_objects::ObjectGap::OutcomeLost,
        crate::semantics_objects::ObjectGap::UnknownDomain,
        crate::semantics_objects::ObjectGap::DomainPruned,
    ];
    assert_eq!(gaps.len(), 52, "every model gap enumerated");
    let mut mapped: Vec<&str> = gaps.iter().map(|gap| gap_label(*gap)).collect();
    mapped.sort_unstable();
    mapped.dedup();
    assert_eq!(mapped.len(), 52, "gap labels are distinct");
    assert!(mapped.iter().all(|label| GAP_REASONS.contains(label)));
    assert!(GAP_REASONS.contains(&"pruned_object_referenced"));
    assert_eq!(GAP_REASONS.len(), 53);

    let roles = [
        (KeyRole::OperationKey, "key"),
        (KeyRole::WrappingKey, "wrapping_key"),
        (KeyRole::WrappedKey, "wrapped_object"),
        (KeyRole::BaseKey, "base_key"),
        (KeyRole::UnwrappingKey, "unwrapping_key"),
        (KeyRole::Other, "other"),
    ];
    for (role, expected) in roles {
        assert_eq!(role_label(role), expected);
        assert!(ROLE_LABELS.contains(&expected));
    }
    let labels = [
        (KeyLabel::Rsa { modulus_bits: 1024 }, "rsa_1024"),
        (KeyLabel::Rsa { modulus_bits: 2048 }, "rsa_2048"),
        (KeyLabel::Rsa { modulus_bits: 3072 }, "rsa_3072"),
        (KeyLabel::Rsa { modulus_bits: 4096 }, "rsa_4096"),
        (KeyLabel::Rsa { modulus_bits: 512 }, "rsa_other"),
        (KeyLabel::Aes { value_len: 16 }, "aes_128"),
        (KeyLabel::Aes { value_len: 24 }, "aes_192"),
        (KeyLabel::Aes { value_len: 32 }, "aes_256"),
        (KeyLabel::Aes { value_len: 8 }, "aes_other"),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp256r1,
            },
            "ec_p256",
        ),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1,
            },
            "ec_p384",
        ),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp521r1,
            },
            "ec_p521",
        ),
    ];
    for (label, expected) in labels {
        assert_eq!(metadata_label(label), expected);
        assert!(METADATA_LABELS.contains(&expected));
    }
    for category in CATEGORY_LABELS {
        assert!(UNIT_LABELS.contains(&unit_for(category)), "{category}");
        assert!(
            UNKNOWN_REASONS.contains(&unbound_reason_for(category)),
            "{category}"
        );
        // Packet 6.07c: KEM binds its qualified receipts
        // (receipt-less terminals still partition
        // role_unavailable via unbound_reason_for).
        let applicable =
            !["generate_key", "generate_key_pair", "digest", "direct"].contains(&category);
        assert_eq!(binds_keys(category), applicable, "{category}");
        let message = matches!(
            category,
            "message_encrypt" | "message_decrypt" | "message_sign" | "message_verify"
        );
        assert_eq!(
            unit_for(category),
            if message {
                "message_contexts"
            } else {
                "operations"
            }
        );
    }
    let queries = [
        (QueryStatus::NotQueried, "not_queried"),
        (QueryStatus::Established, "established"),
        (QueryStatus::Unavailable, "unavailable"),
        (QueryStatus::SizeOnly, "size_only"),
        (QueryStatus::Unsupported, "unsupported"),
        (QueryStatus::Malformed, "malformed"),
        (QueryStatus::Excluded, "excluded"),
    ];
    for (status, expected) in queries {
        assert_eq!(query_label(status), expected);
        assert!(QUERY_STATUSES.contains(&expected));
    }
    let curve = p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1;
    let fields = [
        (FieldState::Unknown, "unknown", None, None),
        (
            FieldState::Value(FieldValue::Scalar(2048)),
            "value",
            Some(2048u16),
            None,
        ),
        (
            FieldState::Value(FieldValue::Curve(curve)),
            "value",
            None,
            Some("secp384r1"),
        ),
        (
            FieldState::Conflict(Some(FieldValue::Scalar(7))),
            "conflict",
            Some(7),
            None,
        ),
        (FieldState::Conflict(None), "conflict", None, None),
        (
            FieldState::Invalidated(Some(FieldValue::Scalar(9))),
            "invalidated",
            Some(9),
            None,
        ),
        (FieldState::Invalidated(None), "invalidated", None, None),
    ];
    for (state, status, scalar, curve_name) in fields {
        let field = metadata_field(state, None, None);
        assert_eq!(field.status, status);
        assert!(FIELD_STATUSES.contains(&status));
        assert_eq!(field.scalar, scalar);
        assert_eq!(field.curve, curve_name);
        if let Some(name) = curve_name {
            assert!(CURVE_LABELS.contains(&name));
        }
    }

    // ---- Rendered output carries exactly the frozen keys/enums. ----
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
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
    for call in [
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Verify", CkRv::SIGNATURE_INVALID.0, 0, op_capture()),
        ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0),
    ] {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &call,
        );
    }
    let r1 = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(r1.status, ObsStatus::Populated);
    let section = object_observations_json(&r1);
    assert_eq!(
        keys_of(&section),
        table(&SECTION_KEYS_V3),
        "rendered section keys"
    );
    assert_eq!(section["version"], 7);
    assert_eq!(section["revision"], 1);
    assert!(STATUS_LABELS.contains(&section["status"].as_str().unwrap()));
    assert_eq!(section["reason"], "none");
    for row in section["sessions"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&SESSION_ROW_KEYS));
        assert!(row["session"].as_u64().is_some());
    }
    assert!(!section["sessions"].as_array().unwrap().is_empty());
    for row in section["objects"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&OBJECT_ROW_KEYS));
        assert_eq!(keys_of(&row["requested"]), table(&METADATA_KEYS_V5));
        assert_eq!(keys_of(&row["established"]), table(&METADATA_KEYS_V5));
        for field in [
            "class",
            "key_type",
            "token",
            "value_len",
            "modulus_bits",
            "ec_params",
        ] {
            assert_eq!(keys_of(&row["requested"][field]), table(&FIELD_KEYS_V6));
            assert_eq!(keys_of(&row["established"][field]), table(&FIELD_KEYS_V6));
            assert!(
                FIELD_STATUSES.contains(&row["established"][field]["status"].as_str().unwrap())
            );
            assert!(QUERY_STATUSES.contains(&row["queries"][field].as_str().unwrap()));
        }
        assert_eq!(keys_of(&row["queries"]), table(&METADATA_KEYS_V5));
        if !row["birth"].is_null() {
            assert_eq!(keys_of(&row["birth"]), table(&BIRTH_KEYS));
        }
        if let Some(label) = row["label"].as_str() {
            assert!(METADATA_LABELS.contains(&label));
        }
        assert!(LIFETIME_LABELS.contains(&row["lifetime"].as_str().unwrap()));
        assert!(ATTRIBUTION_LABELS.contains(&row["attribution"].as_str().unwrap()));
    }
    assert_eq!(section["objects"][0]["lifetime"], "destroyed");
    assert_eq!(section["objects"][0]["label"], "rsa_2048");
    for row in section["key_operations"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&KEY_ROW_KEYS_V7));
        assert!(CATEGORY_LABELS.contains(&row["category"].as_str().unwrap()));
        assert!(ROLE_LABELS.contains(&row["role"].as_str().unwrap()));
        assert!(METADATA_LABELS.contains(&row["metadata_at_use"].as_str().unwrap()));
        assert!(UNIT_LABELS.contains(&row["unit"].as_str().unwrap()));
        let total = row["completed"].as_u64().unwrap()
            + row["failed"].as_u64().unwrap()
            + row["cancelled"].as_u64().unwrap()
            + row["unknown"].as_u64().unwrap()
            + row["active"].as_u64().unwrap()
            + row["key_join_lost"].as_u64().unwrap();
        assert_eq!(row["started"], total, "row equation holds for {row}");
        assert!(row["instance"].as_str().unwrap().starts_with('i'));
    }
    for row in section["unknown_key_operations"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&UNKNOWN_ROW_KEYS));
        assert!(
            row.get("started").is_none(),
            "unknown rows never carry started"
        );
    }
    assert_eq!(keys_of(&section["gaps"]), table(&GAP_KEYS));
    for row in section["gaps"]["rows"].as_array().unwrap() {
        assert_eq!(keys_of(row), table(&GAP_ROW_KEYS));
        assert!(GAP_SUBJECTS.contains(&row["subject"].as_str().unwrap()));
        assert!(GAP_REASONS.contains(&row["reason"].as_str().unwrap()));
    }
    assert_eq!(keys_of(&section["budgets"]), table(&BUDGET_KEYS));
    assert_eq!(section["budgets"]["key_rows"]["limit"], 65536);
    assert_eq!(section["budgets"]["object_rows"]["limit"], 65536);
    assert_eq!(section["budgets"]["allocation_refused"], false);
    assert_eq!(section["budgets"]["refusal_reason"], "none");
    let measured = serde_json::to_vec(&section).unwrap().len();
    assert_eq!(
        section["budgets"]["encoded_bytes"], measured,
        "bytes measured, not estimated"
    );
    let order: Vec<_> = section["key_operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["instance"].as_str().unwrap().to_string(),
                row["object"].as_u64().unwrap(),
                row["category"].as_str().unwrap().to_string(),
                row["role"].as_str().unwrap().to_string(),
                row["metadata_at_use"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted, "key rows sort by full key tuple");

    // ---- Receipt metadata shapes aggregate exactly. ----
    // Hand-built receipts over a REAL object id through the real
    // edge reducer: usable labels prove rows; unknown and
    // requested-only metadata on a valid key row under the honest
    // `unknown` label (requested-only RSA2048 stays untyped); a
    // conflicting or invalid-attribution key partitions unknown with
    // exact reasons and never rows.
    let mut tiny = JointScene::new();
    let tiny_bootstrap = tiny.bootstrap();
    let mut tiny_staging = JointStaging::select_joint(Some(&tiny_bootstrap));
    let mut tiny_edge = EdgeSemantics::default();
    let mut tiny_keyuse = KeyUseReducer::new();
    let mut tiny_sink = Vec::new();
    drive_quantum(
        &mut tiny,
        &mut tiny_staging,
        &mut tiny_edge,
        &mut tiny_keyuse,
        &mut tiny_sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let real_id = tiny.model.project().objects[0].id;
    let sign_fn = crate::kinds::function_id("C_SignInit").unwrap();
    let rsa = KeyLabel::Rsa { modulus_bits: 2048 };
    // (label, attribution_valid, requested, established, conflicted)
    let shapes = [
        (Some(rsa), true, 0x1Fu8, 0x1Fu8, 0u8),
        (Some(rsa), true, 0x1F, 0x1F, 1u8 << 4),
        (None, true, 0u8, 0u8, 0u8),
        (None, true, 0x13u8, 0u8, 0u8),
        (None, false, 0u8, 0u8, 0u8),
    ];
    let mut shape_edge = EdgeSemantics::default();
    let mut shape_keyuse = KeyUseReducer::new();
    for (n, (label, attribution_valid, requested, established, conflicted)) in
        shapes.into_iter().enumerate()
    {
        let receipt = crate::semantics_edge::KeyReceipt {
            key: real_id,
            function: sign_fn,
            input: 0,
            role: KeyRole::OperationKey,
            position: 700 + n as u64,
            metadata: crate::semantics_objects::KeyMetadataFlags {
                requested,
                established,
                conflicted,
            },
            label,
            key_type: None,
            attribution_valid,
            first_observed: false,
            lost: false,
        };
        let mut start_sink = Vec::new();
        let c = init("C_SignInit", 7, RSA_PKCS, 800_000 + n as u64 * 10);
        let origin = EffectOrigin::from(&c);
        shape_edge.observe_joint(&c, &origin, std::slice::from_ref(&receipt), &mut start_sink);
        assert_eq!(start_sink.len(), 1);
        for effect in &start_sink {
            shape_keyuse.observe_effect(instance, effect, Some(&mut assoc_ledger), None);
        }
        let mut end_sink = Vec::new();
        let c = op("C_Sign", 7, 800_005 + n as u64 * 10);
        let origin = EffectOrigin::from(&c);
        shape_edge.observe_with_effects(&c, &origin, &mut end_sink);
        assert_eq!(end_sink.len(), 1);
        for effect in &end_sink {
            shape_keyuse.observe_effect(instance, effect, Some(&mut assoc_ledger), None);
        }
    }
    let shaped_commit = commit(9, &[&tiny_staging], &tiny.model.project(), &shape_keyuse);
    assert_eq!(shaped_commit.status, ObsStatus::Populated);
    let proved = shaped_commit
        .key_operations
        .iter()
        .find(|row| row.metadata_at_use == "rsa_2048")
        .expect("the usable label proves its row");
    assert_eq!((proved.started, proved.completed), (1, 1));
    let untyped = shaped_commit
        .key_operations
        .iter()
        .find(|row| row.metadata_at_use == "unknown")
        .expect("a valid label-less key keeps its row");
    assert_eq!(
        (untyped.started, untyped.completed),
        (2, 2),
        "unknown and requested-only RSA2048 row untyped, never guessed"
    );
    assert_eq!(
        shaped_commit.key_operations.len(),
        2,
        "the usable label and the honest unknown label only"
    );
    let conflicting = shaped_commit
        .unknown_key_operations
        .iter()
        .find(|row| row.reason == "metadata_conflicting")
        .expect("required-field conflict partitions unknown");
    assert_eq!(conflicting.completed, 1);
    let unknown = shaped_commit
        .unknown_key_operations
        .iter()
        .find(|row| row.reason == "metadata_unknown")
        .expect("invalid attribution partitions unknown");
    assert_eq!(unknown.completed, 1, "an invalid key never rows");
    assert!(
        !shaped_commit
            .gaps
            .iter()
            .any(|gap| gap.reason == "pruned_object_referenced"),
        "live objects never dangle"
    );
    // The pruned-reference tripwire is defensive-only: through the
    // model a proved bucket's referent is pinned (N6), so a real
    // commit never dangles — but an inconsistent embedding that
    // commits proved history against a model missing the referent
    // still renders the row (history is immutable) and fires the
    // tripwire loudly, never silently.
    let pruned_model = JointScene::new().model.project();
    assert!(pruned_model.objects.is_empty());
    let pruned_commit = commit(10, &[&tiny_staging], &pruned_model, &shape_keyuse);
    assert_eq!(
        pruned_commit.key_operations.len(),
        2,
        "the proved rows stay"
    );
    let tripwire = pruned_commit
        .gaps
        .iter()
        .find(|gap| gap.reason == "pruned_object_referenced")
        .expect("the inconsistent embedding trips the wire");
    assert_eq!(tripwire.subject, "key_operation");
    assert_eq!(
        tripwire.repeats, 3,
        "only proved buckets retain object references; unknown summaries count outcomes"
    );

    // ---- The status matrix: every feed census maps exactly. ----
    let fresh = JointStaging::select_s1_only();
    let empty_model = JointScene::new().model.project();
    let empty_keyuse = KeyUseReducer::new();
    let never_joint = commit(1, &[&fresh], &empty_model, &empty_keyuse);
    assert_eq!(never_joint.status, ObsStatus::Unavailable);
    assert_eq!(never_joint.reason, "bootstrap_unavailable");
    assert!(never_joint.key_operations.is_empty());
    assert!(never_joint.unknown_key_operations.is_empty());

    // Proof-only refusal: the replayed S1 is preserved (unknown-key
    // rows exist) while no object facts are invented.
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
    let clean = H3DispositionEvidence::scripted_clean(u64::MAX);
    let mut h3 = ScriptedH3Source::once(clean);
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
    assert!(fall_staging.fell_back());
    let fell = commit(
        2,
        &[&fall_staging],
        &fall_scene.model.project(),
        &fall_keyuse,
    );
    // Joint never stops as a whole: the fallback's preserved rows
    // publish as partial, its replayed calls counted unattributed.
    assert_eq!(fell.status, ObsStatus::Partial);
    assert_eq!(fell.reason, "proof_refused_fallback");
    assert!(fell.objects.is_empty(), "fallback invents no object facts");
    assert!(
        !fell.unknown_key_operations.is_empty(),
        "fallback preserves replayed S1"
    );

    // Real loss degrades louder than proof-only refusal.
    let mut loss_scene = JointScene::new();
    let loss_bootstrap = loss_scene.bootstrap();
    let mut loss_staging = JointStaging::select_joint(Some(&loss_bootstrap));
    let mut loss_edge = EdgeSemantics::default();
    let mut loss_keyuse = KeyUseReducer::new();
    let mut loss_sink = Vec::new();
    prepare_call(
        &mut loss_scene,
        &mut loss_staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let loss_failure = loss_scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &loss_bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    // HistoryLoss never consults the finalizer: any scripted source will do.
    let mut loss_h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = loss_staging.apply_algorithm_failure_for_test(
        &loss_failure,
        &mut loss_h3,
        &loss_scene.model,
        loss_scene.adapter.ledger_mut(),
        &mut loss_edge,
        &mut loss_keyuse,
        instance,
        &mut loss_sink,
        None,
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    assert!(loss_staging.degraded_loss());
    let lost = commit(
        3,
        &[&loss_staging],
        &loss_scene.model.project(),
        &loss_keyuse,
    );
    // The disposed call is counted, so the section is partial with
    // its reason named, never a whole-capture unavailability.
    assert_eq!(lost.status, ObsStatus::Partial);
    assert_eq!(lost.reason, "authority_lost");

    // Full budget: the commit surface reports PARTIAL with exact
    // budgets; refused terminals land counted without buckets.
    let mut full_scene = JointScene::new();
    let full_bootstrap = full_scene.bootstrap();
    let mut full_staging = JointStaging::select_joint(Some(&full_bootstrap));
    let mut full_edge = EdgeSemantics::default();
    let mut full_probe = KeyUseReducer::new();
    let mut full_sink = Vec::new();
    drive_quantum(
        &mut full_scene,
        &mut full_staging,
        &mut full_edge,
        &mut full_probe,
        &mut full_sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let full_get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut full_scene,
        &mut full_staging,
        &mut full_edge,
        &mut full_probe,
        &mut full_sink,
        &full_get,
    );
    drive_quantum(
        &mut full_scene,
        &mut full_staging,
        &mut full_edge,
        &mut full_probe,
        &mut full_sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let full_start = full_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    let mut full_keyuse = KeyUseReducer::with_capacity(2);
    full_keyuse.observe_effect(
        RegistryInstanceId::from_raw(0),
        &full_start,
        Some(&mut assoc_ledger),
        None,
    );
    full_keyuse.observe_effect(
        RegistryInstanceId::from_raw(1),
        &full_start,
        Some(&mut assoc_ledger),
        None,
    );
    full_keyuse.observe_effect(
        RegistryInstanceId::from_raw(2),
        &full_start,
        Some(&mut assoc_ledger),
        None,
    );
    assert!(full_keyuse.evidence().partial);
    let partial = commit(
        4,
        &[&full_staging],
        &full_scene.model.project(),
        &full_keyuse,
    );
    assert_eq!(partial.status, ObsStatus::Partial);
    assert_eq!(partial.reason, "row_budget_exhausted");
    assert_eq!(partial.budgets.key_occupied, 2);
    assert_eq!(partial.budgets.key_refused, 1);
    // The refused start's terminal lands counted without a bucket.
    let mut full_end_sink = Vec::new();
    drive_quantum(
        &mut full_scene,
        &mut full_staging,
        &mut full_edge,
        &mut KeyUseReducer::new(),
        &mut full_end_sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let full_end = full_end_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .cloned()
        .expect("sign terminal");
    full_keyuse.observe_effect(
        RegistryInstanceId::from_raw(2),
        &full_end,
        Some(&mut assoc_ledger),
        None,
    );
    assert_eq!(full_keyuse.evidence().refused_terminals, 1);

    // The producer emits only feed/budget reasons: publisher reasons
    // (publication/sink/serialization) never come from a commit.
    for reason in [
        r1.reason,
        never_joint.reason,
        fell.reason,
        lost.reason,
        partial.reason,
    ] {
        assert!(
            [
                "none",
                "bootstrap_unavailable",
                "proof_refused_fallback",
                "authority_lost",
                "row_budget_exhausted",
                // Ruled contract: the producer names retained evidence
                // with no live Joint feed live_joint_feed_absent.
                "live_joint_feed_absent",
            ]
            .contains(&reason),
            "producer-only reason: {reason}"
        );
    }

    // ---- Stale publication: the last complete revision survives with
    // its rows and budgets intact, relabeled in place. ----
    let mut small_scene = JointScene::new();
    let small_bootstrap = small_scene.bootstrap();
    let mut small_staging = JointStaging::select_joint(Some(&small_bootstrap));
    let mut small_edge = EdgeSemantics::default();
    let mut small_keyuse = KeyUseReducer::new();
    let mut small_sink = Vec::new();
    for call in [
        ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    ] {
        drive_quantum(
            &mut small_scene,
            &mut small_staging,
            &mut small_edge,
            &mut small_keyuse,
            &mut small_sink,
            &call,
        );
    }
    let small_r1 = commit(
        1,
        &[&small_staging],
        &small_scene.model.project(),
        &small_keyuse,
    );
    for call in [
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Verify", CkRv::OK.0, 0, op_capture()),
    ] {
        drive_quantum(
            &mut small_scene,
            &mut small_staging,
            &mut small_edge,
            &mut small_keyuse,
            &mut small_sink,
            &call,
        );
    }
    let small_r2 = commit(
        2,
        &[&small_staging],
        &small_scene.model.project(),
        &small_keyuse,
    );
    assert!(
        small_r2.budgets.encoded_bytes > small_r1.budgets.encoded_bytes,
        "the second revision is genuinely bigger"
    );
    let mut publisher = ObservationPublisher::new();
    assert_eq!(publisher.publish(small_r1.clone()).revision, 1);
    assert_eq!(
        publisher.publication().unwrap().status,
        ObsStatus::Populated
    );
    let mut limited = ObservationPublisher::with_byte_limit(small_r1.budgets.encoded_bytes);
    assert_eq!(limited.publish(small_r1.clone()).revision, 1);
    let stale = limited.publish(small_r2.clone());
    assert_eq!(stale.status, ObsStatus::Stale);
    assert_eq!(stale.reason, "publication_budget_exhausted");
    assert_eq!(
        stale.revision, 1,
        "the retained revision, not the refused one"
    );
    assert_eq!(
        stale.key_operations, small_r1.key_operations,
        "rows survive intact"
    );
    assert_eq!(stale.objects, small_r1.objects);
    assert_eq!(
        stale.budgets, small_r1.budgets,
        "budgets keep content state"
    );
    // An over-budget first publication yields the pre-reserved
    // negative: unavailable + cause, no rows, no big allocation.
    let mut starved = ObservationPublisher::with_byte_limit(10);
    let negative = starved.publish(small_r1.clone());
    assert_eq!(negative.status, ObsStatus::Unavailable);
    assert_eq!(negative.reason, "publication_budget_exhausted");
    assert_eq!(negative.revision, 1);
    assert!(negative.key_operations.is_empty() && negative.objects.is_empty());
    assert!(negative.budgets.encoded_bytes < small_r1.budgets.encoded_bytes);

    // ---- Failed sinks stale the retained publication without a new
    // snapshot; unavailable publications have nothing to stale. ----
    let attempts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let fault = crate::inventory_events::EventFault {
        kind: "key_operations_observed",
        final_pass_only: false,
        after_ended: false,
        attempts: attempts.clone(),
    };
    let anon = tempfile::tempfile().unwrap();
    let mut failing = EventWriter::anonymous_test_sink(anon);
    failing.fault = Some(fault);
    let mut failing_emitter = KeyOperationEmitter::new();
    let error = failing_emitter
        .emit(&mut failing, &small_r1, 1_000)
        .unwrap_err();
    assert!(error.contains("key_operations_observed"), "{error}");
    let tried: Vec<String> = attempts.borrow().clone();
    assert!(
        tried.contains(&"object_observed".to_string()),
        "objects went first: {tried:?}"
    );
    assert!(tried.contains(&"key_operations_observed".to_string()));
    let before_rows = publisher.publication().unwrap().key_operations.clone();
    publisher.note_sink_failed();
    let staled = publisher.publication().unwrap();
    assert_eq!(staled.status, ObsStatus::Stale);
    assert_eq!(staled.reason, "sink_failed");
    assert_eq!(staled.revision, 1, "same revision, no new snapshot");
    assert_eq!(
        staled.key_operations, before_rows,
        "history, not fresh authority"
    );
    let mut no_rows = ObservationPublisher::new();
    no_rows.publish(ObjectObservations::unavailable(5, "bootstrap_unavailable"));
    no_rows.note_sink_failed();
    assert_eq!(
        no_rows.publication().unwrap().status,
        ObsStatus::Unavailable
    );
    assert_eq!(
        no_rows.publication().unwrap().reason,
        "bootstrap_unavailable"
    );

    // ---- Deferred delivery: the per-pass cap spreads rows across
    // passes without loss; the full stream reconstructs exactly. ----
    let dir = private_tempdir();
    let path = dir.path().join("slow.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut slow = KeyOperationEmitter::with_cap(2);
    let total_rows = small_r2.objects.len()
        + small_r2.key_operations.len()
        + small_r2.unknown_key_operations.len();
    assert!(total_rows > 2, "the cap binds");
    let mut delivered = 0usize;
    for _ in 0..total_rows + 1 {
        let out = slow.emit(&mut writer, &small_r2, 1_000).unwrap();
        delivered += out.emitted;
        if out.emitted == 0 {
            break;
        }
    }
    assert_eq!(delivered, total_rows, "every row eventually delivers");
    assert_eq!(slow.tracked(), total_rows);
    assert!(slow.deferred_total() > 0, "deferrals counted, not silent");
    drop(writer);
    let lines = read_stream(dir.path(), "slow.jsonl");
    let mut presentation = harness_presentation();
    presentation.object_observations = small_r2.clone();
    let document = render_json_from_presentation(&presentation);
    assert_reconstructed_eq_json(&reconstruct(&lines), &document["object_observations"], true);

    // ---- The snapshot path carries the same section and rows. ----
    let snap_path = dir.path().join("snap.jsonl");
    let mut snap_writer = EventWriter::create(&snap_path, 1 << 20, 5).unwrap();
    crate::inventory_events::emit_snapshot_as_events(&mut snap_writer, &presentation, 3_000)
        .unwrap();
    drop(snap_writer);
    let snap_lines = read_stream(dir.path(), "snap.jsonl");
    let snapshot = snap_lines
        .iter()
        .find(|line| line["kind"] == "snapshot")
        .expect("snapshot marker present");
    assert_eq!(
        snapshot["event"]["object_observations"],
        document["object_observations"]
    );
    assert_reconstructed_eq_json(
        &reconstruct(&snap_lines),
        &document["object_observations"],
        true,
    );
}
