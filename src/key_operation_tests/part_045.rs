
/// End to end (keymeta Tasks 2+3): real SoftHSM RSA signature
/// lengths flow from BPF-shaped 648-byte END wire records through
/// the seal into size inference and JSON output. The (mechanism,
/// length) pairs are observed provider outputs (the probe prints
/// what C_Sign returned); the test never assumes a length. Each
/// stage is pinned: the seal settles Value(observed), the reducer
/// infers RSA with the classified size, and the projection renders
/// the inferred size.
/// prerequisites skip explicitly; anything failing afterwards fails
/// the lane.
#[test]
fn keymeta_softhsm_sign_lengths_flow_from_wire_to_json() {
    use crate::key_operation_projection::{KeyAggRow, ObjectObservations, ObsStatus, inferred_size_json, key_row_json};
    let missing = ledger_prerequisites();
    if !missing.is_empty() {
        eprintln!(
            "SKIP keymeta_softhsm_sign_lengths_flow_from_wire_to_json: missing {}",
            missing.join(", ")
        );
        return;
    }
    let observed = run_size_probe();
    let mechanism = observed[0].0;
    let length = observed[0].1;
    assert_eq!(
        mechanism, 0x0001,
        "the probe signs under CKM_RSA_PKCS: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .all(|(mech, len)| (*mech, *len) == (mechanism, length)),
        "one key signs one length: {observed:?}"
    );
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    assert!(keyuse.key_sizes_enabled(), "sizes ride flag-on");
    // One Init per terminal: each C_Sign completes its own machine,
    // so every observed length attributes (a bare repeat Sign would
    // orphan for lack of an open machine).
    let mut calls = vec![ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)];
    for _ in &observed {
        calls.push(ShapedS1::shaped(
            "C_SignInit",
            CkRv::OK.0,
            mechanism,
            init_capture(),
        ));
        calls.push(ShapedS1 {
            length_value: Some(length),
            ..ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture())
        });
    }
    for call in &calls {
        prepare_call(&mut scene, &mut staging, call);
        let success = scene.seal().expect("quantum seals");
        assert_eq!(success.prefix.settled().len(), 1, "{}", call.name);
        match call.length_value {
            Some(value) => assert_eq!(
                success.prefix.settled()[0].length,
                Some(LengthOutcome::Value(value)),
                "{} settles its observed length",
                call.name
            ),
            None => assert_eq!(
                success.prefix.settled()[0].length,
                None,
                "{} carries no trailer",
                call.name
            ),
        }
        let (outcome, refused) = staging.apply_seal(
            &success,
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
            SealApplyOutcome::ReplayedOne,
            "{} replays once",
            call.name
        );
        assert_eq!(refused, 0, "no bound refusal in the quantum");
    }
    let inferred = keyuse.inferred_map();
    assert_eq!(inferred.len(), 1, "one sign bucket infers: {inferred:?}");
    let (bucket, keys) = inferred.iter().next().expect("one bucket");
    let objects = scene.model.project().objects;
    assert_eq!(objects.len(), 1, "one operation key: {objects:?}");
    assert_eq!(
        bucket.object,
        objects[0].id.as_u64(),
        "the operation key infers"
    );
    assert_eq!(bucket.category, "sign");
    assert_eq!(bucket.role, "key");
    assert_eq!(keys.family.status, InferredStatus::Inferred);
    assert_eq!(keys.family.value, Some(KeyFamily::Rsa));
    assert_eq!(keys.size.status, InferredStatus::Inferred);
    assert_eq!(keys.size.completions, observed.len() as u64);
    let (detail, tag) = keys.size.detail.as_ref().expect("classified size");
    assert_eq!(*tag, EvidenceTag::SignOutput);
    match detail {
        SizeDetail::Rsa {
            size_class,
            modulus_bytes,
        } => {
            assert_eq!(*size_class, Some(2048), "observed RSA-2048 classifies");
            assert_eq!(
                *modulus_bytes, length,
                "modulus carries the observed length"
            );
        }
        other => panic!("expected an RSA size detail, got {other:?}"),
    }
    let rendered = inferred_size_json(&keys.size);
    assert_eq!(
        rendered,
        serde_json::json!({
            "status": "inferred",
            "detail": {
                "kind": "rsa",
                "size_class": 2048,
                "modulus_bytes": length,
                "evidence": "sign_output",
            },
            "completions": observed.len() as u64,
        }),
        "the section renders the inferred size"
    );
    let counters = keyuse
        .aggregates()
        .get(bucket)
        .expect("the sign bucket aggregates");
    let row = KeyAggRow {
        instance: bucket.instance.label(),
        object: bucket.object,
        category: bucket.category,
        role: bucket.role,
        metadata_at_use: bucket.metadata,
        unit: crate::semantics_key_use::unit_for(bucket.category),
        started: counters.started,
        completed: counters.completed,
        failed: counters.failed,
        cancelled: counters.cancelled,
        unknown: counters.unknown,
        active: counters.active,
        key_join_lost: counters.key_join_lost,
        inferred: keys.clone(),
        type_established: false,
    };
    let mut observations = ObjectObservations::unavailable(1, "none");
    observations.status = ObsStatus::Populated;
    observations.reason = "none";
    observations.key_operations = vec![row];
    assert_eq!(
        key_row_json(&observations.key_operations[0])["inferred_size"],
        rendered,
        "the row carries the rendered size"
    );
}

// ---------------------------------------------------------------------------
// Keymeta Task 3: contract twins (schema pins, closed JSON shapes,
// revision bytes).
// ---------------------------------------------------------------------------

/// The schema pins the inferred-keys contract: 15 proved-row keys, the
/// closed inferred shapes with exact enums, and the section version
/// constant.
#[test]
fn key_operation_schema_pins_inferred_keys() {
    use crate::key_operation_projection::contract::{INFERRED_FAMILY_KEYS, INFERRED_SIZE_KEYS, KEY_ROW_KEYS};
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
    let table =
        |keys: &[&str]| -> Vec<String> { sorted(keys.iter().map(|key| key.to_string()).collect()) };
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
        required("/$defs/key_row/required"),
        table(&KEY_ROW_KEYS),
        "rows require all 15 keys"
    );
    assert_eq!(
        required("/$defs/inferred_family/required"),
        table(&["status", "value", "completions"]),
        "conflict keys stay optional"
    );
    assert_eq!(
        required("/$defs/inferred_size/required"),
        table(&["status", "detail", "completions"]),
        "conflict keys stay optional"
    );
    assert_eq!(
        INFERRED_FAMILY_KEYS.to_vec(),
        vec![
            "status",
            "value",
            "completions",
            "conflict_value",
            "conflict_completions",
            "further_conflicts",
        ]
    );
    assert_eq!(
        INFERRED_SIZE_KEYS.to_vec(),
        vec![
            "status",
            "detail",
            "completions",
            "conflict_detail",
            "further_conflicts",
        ]
    );
    assert_eq!(
        names("/$defs/inferred_family/properties/status/enum"),
        table(&["inferred", "unknown", "conflicting", "unsupported"])
    );
    assert_eq!(
        names("/$defs/inferred_family/properties/value/enum").len(),
        21,
        "twenty-one family values"
    );
    assert_eq!(
        names("/$defs/size_detail/properties/kind/enum"),
        table(&[
            "rsa",
            "rsa_nonstandard",
            "ec",
            "ec_class",
            "eddsa",
            "dsa_class",
            "pqc_set",
            "wrapped_material",
        ])
    );
    assert_eq!(
        names("/$defs/size_detail/properties/evidence/enum"),
        table(&[
            "sign_output",
            "verify_input",
            "encrypt_output",
            "decrypt_input",
            "wrap_output",
            "unwrap_input",
            "encapsulate_output",
            "decapsulate_input",
        ])
    );
    assert_eq!(
        names("/$defs/size_detail/properties/curve/enum"),
        table(&["p256", "p384", "p521", "ed25519", "ed448"])
    );
    assert_eq!(
        names("/$defs/size_detail/properties/label/enum"),
        table(&["dsa_1024", "dsa_2048_224", "dsa_2048_256_or_3072"])
    );
    assert_eq!(
        names("/$defs/size_detail/properties/parameter_set/enum").len(),
        12,
        "twelve PQC parameter sets"
    );
}

/// The schema carries the whole unknown-reason vocabulary, with
/// `same_thread_nested` on rows and gaps.
#[test]
fn key_operation_schema_pins_same_thread_nested_reason() {
    use crate::key_operation_projection::contract::UNKNOWN_REASONS;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .expect("schema file reads"),
    )
    .expect("schema parses");
    let values = |pointer: &str| -> Vec<String> {
        let mut values: Vec<String> = schema
            .pointer(pointer)
            .expect("pointer present")
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect();
        values.sort();
        values
    };
    let mut reasons: Vec<String> = UNKNOWN_REASONS.iter().map(|key| key.to_string()).collect();
    reasons.sort();
    assert_eq!(values("/$defs/unknown_reason/enum"), reasons);
    for gap in ["same_thread_nested", "unknown_mechanism_rows_refused"] {
        assert!(
            values("/$defs/gap_reason/enum").contains(&gap.to_string()),
            "{gap} is a named gap"
        );
    }
}

/// A real nested commit, through the edge and reducer and never
/// hand-built JSON, validates against the schema and names the reason.
#[test]
fn key_operation_schema_accepts_a_real_nested_commit() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::object_observations_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::CompletionEvidence;
    use crate::semantics_key_use::KeyUseReducer;
    // Real nested output: an internal sign terminal through the edge and
    // reducer into a committed section.
    let instance = RegistryInstanceId::from_raw(3);
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    for (facts, internal) in [
        (init("C_SignInit", 7, RSA_PKCS, 100), true),
        (op("C_Sign", 7, 200), true),
    ] {
        edge.observe_joint_with_resources(
            &facts,
            &EffectOrigin::from(&facts),
            &[],
            &CompletionEvidence::NONE,
            internal,
            &mut sink,
        )
        .expect("nested call replays");
    }
    for effect in &sink {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let scene = JointScene::new();
    let staging = JointStaging::select_s1_only();
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let rendered = object_observations_json(&committed);
    assert!(
        rendered["unknown_key_operations"]
            .as_array()
            .expect("unknown rows render")
            .iter()
            .any(|row| row["category"] == "sign" && row["reason"] == "same_thread_nested"),
        "the rendered section names the nested row"
    );
    assert_valid_section(&rendered);
}

/// The size-detail linkage is closed: `detail`/`conflict_detail`
/// reference the one closed `size_detail` shape, so a malformed
/// detail cannot validate.
#[test]
fn key_operation_schema_detail_references_closed_shape() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        schema.pointer("/$defs/inferred_size/properties/detail/anyOf"),
        Some(&serde_json::json!([
            {"type": "null"},
            {"$ref": "#/$defs/size_detail"}
        ])),
        "detail is null or the closed shape"
    );
    assert_eq!(
        schema
            .pointer("/$defs/inferred_size/properties/conflict_detail/$ref")
            .and_then(|value| value.as_str()),
        Some("#/$defs/size_detail"),
        "conflict_detail is the closed shape"
    );
    assert_eq!(
        schema.pointer("/$defs/size_detail/additionalProperties"),
        Some(&serde_json::Value::Bool(false)),
        "the shared shape stays closed"
    );
}

/// Proved rows render the closed inferred shapes exactly, with
/// conflict keys omitted unless present.
#[test]
fn key_row_json_renders_inferred_keys() {
    use crate::key_operation_projection::{KeyAggRow, key_row_json};
    use crate::semantics_key_use::{FamilyState, SizeState};
    let row = KeyAggRow {
        instance: "i3".to_string(),
        object: 7,
        category: "sign",
        role: "key",
        metadata_at_use: "unknown",
        unit: "operations",
        started: 12,
        completed: 12,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        key_join_lost: 0,
        inferred: RowInference {
            family: FamilyState {
                status: InferredStatus::Conflicting,
                value: Some(KeyFamily::Rsa),
                completions: 12,
                value_completions: 9,
                conflict_value: Some(KeyFamily::Ec),
                conflict_completions: 1,
                further: 2,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Conflicting,
                detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(2048),
                        modulus_bytes: 256,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 12,
                conflict_detail: Some((
                    SizeDetail::Rsa {
                        size_class: Some(3072),
                        modulus_bytes: 384,
                    },
                    EvidenceTag::SignOutput,
                )),
                further: 1,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
        type_established: false,
    };
    let rendered = key_row_json(&row);
    assert_eq!(
        rendered,
        serde_json::json!({
            "instance": "i3",
            "object": 7,
            "category": "sign",
            "role": "key",
            "metadata_at_use": "unknown",
            "unit": "operations",
            "started": 12,
            "completed": 12,
            "failed": 0,
            "cancelled": 0,
            "unknown": 0,
            "active": 0,
            "key_join_lost": 0,
            "inferred_family": {
                "status": "conflicting",
                "value": "rsa",
                "completions": 12,
                "conflict_value": "ec",
                "conflict_completions": 1,
                "further_conflicts": 2
            },
            "inferred_size": {
                "status": "conflicting",
                "detail": {"kind": "rsa", "size_class": 2048,
                           "modulus_bytes": 256, "evidence": "sign_output"},
                "completions": 12,
                "conflict_detail": {"kind": "rsa", "size_class": 3072,
                                    "modulus_bytes": 384,
                                    "evidence": "sign_output"},
                "further_conflicts": 1
            }
        })
    );
    // Unknown renders null details with no reason key and no conflict
    // keys; valued-only rows omit conflict and further keys.
    let row = KeyAggRow {
        inferred: RowInference {
            family: FamilyState {
                status: InferredStatus::Unknown,
                value: None,
                completions: 2,
                value_completions: 0,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: Some(crate::keymeta::REASON_UNLISTED_MECHANISM),
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Inferred,
                detail: Some((
                    SizeDetail::WrappedMaterial {
                        material_octets: 24,
                        octets: 32,
                    },
                    EvidenceTag::WrapOutput,
                )),
                completions: 2,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
        ..row
    };
    let rendered = key_row_json(&row);
    assert_eq!(
        rendered["inferred_family"],
        serde_json::json!({
            "status": "unknown",
            "value": null,
            "completions": 2
        })
    );
    assert_eq!(
        rendered["inferred_size"],
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "wrapped_material", "material_octets": 24,
                       "octets": 32, "evidence": "wrap_output",
                       "about": "wrapped"},
            "completions": 2
        })
    );
}

/// Every inferred-key transition changes the row's JSON bytes, so the
/// digest-driven JSONL emitter re-sends the row at its new revision.
#[test]
fn key_row_json_revision_changes_bytes() {
    use crate::key_operation_projection::{KeyAggRow, key_row_json};
    use crate::semantics_key_use::{FamilyState, SizeState};
    let row = |size_class: Option<u16>| KeyAggRow {
        instance: "i3".to_string(),
        object: 7,
        category: "sign",
        role: "key",
        metadata_at_use: "unknown",
        unit: "operations",
        started: 1,
        completed: 1,
        failed: 0,
        cancelled: 0,
        unknown: 0,
        active: 0,
        key_join_lost: 0,
        inferred: RowInference {
            family: FamilyState {
                status: InferredStatus::Inferred,
                value: Some(KeyFamily::Rsa),
                completions: 1,
                value_completions: 1,
                conflict_value: None,
                conflict_completions: 0,
                further: 0,
                reason: None,
                further_seen: 0,
            },
            size: SizeState {
                status: InferredStatus::Inferred,
                detail: Some((
                    SizeDetail::Rsa {
                        size_class,
                        modulus_bytes: 256,
                    },
                    EvidenceTag::SignOutput,
                )),
                completions: 1,
                conflict_detail: None,
                further: 0,
                reason: None,
                further_seen: Vec::new(),
                rsa_further_seen: [0; 32],
                wrapped_further_seen: None,
            },
        },
        type_established: false,
    };
    let before = serde_json::to_string(&key_row_json(&row(Some(2048)))).unwrap();
    let after = serde_json::to_string(&key_row_json(&row(Some(3072)))).unwrap();
    assert_ne!(before, after, "valued transitions change row bytes");
    assert!(before.contains("2048"), "the class renders:\n{before}");
}

// ---------------------------------------------------------------------------
// Keymeta Task 3 (R4 RED): conflict-dedup twins (further counts
// distinct values once each, repeats never double-count).
// ---------------------------------------------------------------------------

/// Family further-values count distinct values, never completions:
/// repeats of the third value leave `further` at 1 while the block
/// total keeps counting.
#[test]
fn keymeta_family_further_counts_distinct_once() {
    use crate::semantics_key_use::FamilyState;
    let mut state = FamilyState::default();
    for mechanism in [0x0001u64, 0x1044, 0x1087, 0x1087, 0x1087] {
        state.accumulate_family(None, mechanism);
    }
    assert_eq!(state.status, InferredStatus::Conflicting);
    assert_eq!(state.value, Some(KeyFamily::Rsa));
    assert_eq!(state.value_completions, 1);
    assert_eq!(state.conflict_value, Some(KeyFamily::Ec));
    assert_eq!(state.conflict_completions, 1);
    assert_eq!(state.further, 1);
    assert_eq!(state.completions, 5);
}

/// Same-value repeats never conflict: the value stands with full
/// support, and same sizes keep the first tag.
#[test]
fn keymeta_same_value_repeats_never_conflict() {
    use crate::semantics_key_use::{FamilyState, SizeInput, SizeState};
    let mut family = FamilyState::default();
    for _ in 0..2 {
        family.accumulate_family(None, 0x0001);
    }
    assert_eq!(family.status, InferredStatus::Inferred);
    assert_eq!(family.value, Some(KeyFamily::Rsa));
    assert_eq!(family.completions, 2);
    assert_eq!(family.value_completions, 2);
    assert_eq!(family.conflict_value, None);
    let mut size = SizeState::default();
    for _ in 0..2 {
        size.accumulate_size(
            None,
            None,
            Some(0x0001),
            Some(EvidenceTag::SignOutput),
            SizeInput::Value(256),
        );
    }
    assert_eq!(size.status, InferredStatus::Inferred);
    assert_eq!(size.completions, 2);
    assert_eq!(
        size.detail.as_ref().map(|(_, tag)| *tag),
        Some(EvidenceTag::SignOutput)
    );
    assert_eq!(size.conflict_detail, None);
}
