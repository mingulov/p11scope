
/// Registry level of the exit-hold watchdog note: calls a Joint
/// feed staged but never saw sealed count once as
/// `watchdog_no_progress` after the trip (noted twice: once), and
/// nothing counts before the trip.
#[test]
fn key_operation_registry_watchdog_trip_counts_staged_joint_calls() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    // Two more calls stage; no seal ever arrives for them.
    for shape in [&init, &sign] {
        let (facts, position) = guarded.admit_shape(shape);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    }
    let before = guarded.registry.joint_observations(80);
    assert!(
        before
            .unattributed
            .iter()
            .all(|row| row.reason != "watchdog_no_progress"),
        "no watchdog count before the trip: {:?}",
        before.unattributed
    );
    guarded.registry.note_joint_watchdog_trip();
    guarded.registry.note_joint_watchdog_trip();
    let after = guarded.registry.joint_observations(81);
    assert_eq!(
        after.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "watchdog_no_progress",
            count: 2,
        }],
        "the two unsealed staged calls count once each: {:?}",
        after.unattributed
    );
    let proved_signs: u64 = after
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum();
    assert_eq!(proved_signs, 1, "the sealed sign keeps its row");
}

/// Observer-first live shape (fedora DEMO-4 Chromium): the journal
/// is linked but no feed ever reached Joint (no birth landed), while
/// the browser's key calls still reached the registry. The section
/// must publish `partial` with every such call counted under a named
/// reason, never a silent `unavailable` with the presented signs
/// unaccounted. A capture that observed nothing stays unavailable.
#[test]
fn key_operation_linked_without_birth_publishes_partial_with_counted_calls() {
    let mut guarded = GuardedScene::new();
    guarded.registry.note_journal_linked(true);
    let (late_key, _) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    guarded.drive_s1only(&late_key, &init);
    guarded.drive_s1only(&late_key, &sign);
    let (facts, position) = guarded.admit_shape(&sign);
    guarded
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            late_key.clone(),
            CallerId(99),
            position,
            facts,
        ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let observations = guarded.registry.joint_observations(90);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "bootstrap_unavailable"),
        "counted calls make the no-birth section partial"
    );
    assert_eq!(
        observations.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "started_before_attach",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "foreign_or_unproven_caller",
                count: 1,
            },
        ],
        "every observed key call counts once: {:?}",
        observations.unattributed
    );
    assert!(observations.key_operations.is_empty(), "no row is guessed");

    let mut quiet = GuardedScene::new();
    quiet.registry.note_journal_linked(true);
    let _ = quiet.register(1);
    let observations = quiet.registry.joint_observations(91);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Unavailable, "bootstrap_unavailable"),
        "nothing observed stays unavailable"
    );
    assert!(observations.unattributed.is_empty());
}

/// A never-Joint direct twin on a linked lane: no session, object or
/// key row is invented, and its direct key calls count once as
/// `started_before_attach` in a partial section.
fn assert_no_birth_counts_only(
    after: crate::key_operation_projection::ObjectObservations,
    before: &crate::key_operation_projection::ObjectObservations,
    direct: u64,
) {
    assert_eq!(
        (after.status, after.reason),
        (ObsStatus::Partial, "bootstrap_unavailable"),
        "counted direct calls make the no-birth section partial"
    );
    assert_eq!(
        after.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "started_before_attach",
            count: direct,
        }],
        "every direct key call counts once"
    );
    assert_eq!(after.sessions, before.sessions, "no session invented");
    assert_eq!(after.objects, before.objects, "no object invented");
    assert_eq!(
        after.key_operations, before.key_operations,
        "no key row invented"
    );
    assert_eq!(after.unknown_key_operations, before.unknown_key_operations);
}

/// A fallback before any Joint delivery: no session, object or key
/// row appears beyond the earlier publication, and the replayed
/// calls count once under `proof_refused_fallback` in a partial
/// section (never a silent unavailable).
fn assert_fallback_counts_only(
    after: crate::key_operation_projection::ObjectObservations,
    before: &crate::key_operation_projection::ObjectObservations,
    replayed: u64,
) {
    assert_eq!(
        (after.status, after.reason),
        (ObsStatus::Partial, "proof_refused_fallback"),
        "the counted fallback names itself"
    );
    assert_eq!(
        after.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "proof_refused_fallback",
            count: replayed,
        }],
        "every replayed call counts once"
    );
    assert_eq!(after.sessions, before.sessions, "no session invented");
    assert_eq!(after.objects, before.objects, "no object invented");
    assert_eq!(
        after.key_operations, before.key_operations,
        "no key row invented"
    );
    assert_eq!(after.unknown_key_operations, before.unknown_key_operations);
}

/// Late attach: an instance registered without a witnessed birth
/// keeps its S1 counts and counts its calls as
/// `started_before_attach`, while a Joint sibling that started
/// cleanly attributes exactly. One capture, partial honesty.
#[test]
fn key_operation_late_attach_counts_and_joint_sibling_attributes() {
    let mut guarded = GuardedScene::new();
    let (late_key, _) = guarded.register(1);
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(2);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(2);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    guarded.drive_s1only(&late_key, &init);
    guarded.drive_s1only(&late_key, &sign);
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    let observations = guarded.registry.joint_observations(51);
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "started_before_attach",
            count: 2,
        }],
        "the pre-attach instance's two calls count once each"
    );
    // The clean Joint sign attributes to its first-observed key:
    // a per-key row under the `unknown` metadata label (DEMO-4),
    // not the capture-wide metadata_unknown bucket.
    let joint_completed: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .map(|row| row.completed)
        .sum();
    assert_eq!(joint_completed, 1, "the clean Joint sign attributes");
    let late_completed: u64 = observations
        .unknown_key_operations
        .iter()
        .filter(|row| row.category == "sign" && row.reason == "unbound")
        .map(|row| row.completed)
        .sum();
    assert_eq!(late_completed, 1, "the late sign keeps its S1 count");
}

/// A foreign (unbound) caller mid-capture is refused and counted;
/// the proven caller's Joint rows are untouched.
#[test]
fn key_operation_foreign_caller_counts_without_ending_joint() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );

    // One call from a caller the instance is not bound to.
    let (facts, position) = guarded.admit_shape(&sign);
    guarded
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            joint_key.clone(),
            CallerId(99),
            position,
            facts,
        ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());

    // The proven caller continues exactly.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    let observations = guarded.registry.joint_observations(52);
    assert_eq!(observations.status, ObsStatus::Populated);
    assert!(
        observations
            .unattributed
            .iter()
            .any(|row| { row.reason == "foreign_or_unproven_caller" && row.count == 1 }),
        "the foreign call counts once: {:?}",
        observations.unattributed
    );
    let completed: u64 = observations
        .unknown_key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum::<u64>()
        + observations
            .key_operations
            .iter()
            .filter(|row| row.category == "sign")
            .map(|row| row.completed)
            .sum::<u64>();
    assert_eq!(completed, 1, "only the proven sign completes");
}

/// A lost staged record disposes as counted history; the same feed
/// above the barrier and a sibling instance keep attributing.
#[test]
fn key_operation_lost_record_counts_and_siblings_continue() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (sibling_key, _) = guarded.register(2);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    // Stage one more init, then lose it below a barrier.
    let (facts, staged_at) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, staged_at, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    let barrier = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    assert!(barrier > staged_at, "non-vacuous: barrier above the queue");
    guarded.registry.note_instance_semantic_loss(loss(
        Scope::Exact(joint_key.clone()),
        position(guarded.domain, barrier),
        InstanceReason::SemanticLoss,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 0);

    // Above the barrier the feed attributes again; the sibling
    // was never touched.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    guarded.drive_s1only(&sibling_key, &init);
    guarded.drive_s1only(&sibling_key, &sign);

    let observations = guarded.registry.joint_observations(53);
    assert!(
        observations
            .unattributed
            .iter()
            .any(|row| row.reason == "record_lost" && row.count == 1),
        "the disposed record counts once: {:?}",
        observations.unattributed
    );
    let joint_completed: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .map(|row| row.completed)
        .sum();
    assert_eq!(joint_completed, 2, "both Joint signs attribute");
}

/// The v3 schema file mirrors the frozen contract tables: section
/// keys, the unattributed row keys, the reason enum, and the
/// version constant cannot drift from the renderer.
#[test]
fn key_operation_schema_v3_pins_unattributed_contract() {
    use crate::key_operation_projection::contract::{SECTION_KEYS_V3, UNATTRIBUTED_ROW_KEYS};
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v3.schema.json"),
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
    assert_eq!(schema["properties"]["version"]["const"], 3);
    assert_eq!(
        required("/required"),
        sorted(SECTION_KEYS_V3.iter().map(|key| key.to_string()).collect())
    );
    assert_eq!(
        required("/$defs/unattributed_row/required"),
        sorted(
            UNATTRIBUTED_ROW_KEYS
                .iter()
                .map(|key| key.to_string())
                .collect()
        )
    );
    assert_eq!(
        required("/$defs/unattributed_row/properties/reason/enum"),
        sorted(
            crate::key_operation_projection::UNATTRIBUTED_REASONS
                .iter()
                .map(|reason| reason.to_string())
                .collect()
        )
    );
}

/// The v4 schema file mirrors the frozen contract tables: same
/// section keys as v3 (unattributed required, possibly empty), the
/// version constant 4, and the metadata enum extended by exactly
/// the `unknown` label for label-less proved keys.
#[test]
fn key_operation_schema_v4_pins_unknown_metadata_contract() {
    use crate::key_operation_projection::contract::{
        METADATA_LABELS, METADATA_LABELS_V4, SECTION_KEYS_V3,
    };
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v4.schema.json"),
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
    assert_eq!(schema["properties"]["version"]["const"], 4);
    // `unattributed` is always present in v4 and may be empty: a v4
    // section with exact rows and nothing unattributed is valid.
    assert_eq!(
        schema["properties"]["unattributed"]["minItems"], 0,
        "an empty unattributed list is a valid v4 section"
    );
    assert_eq!(
        required("/required"),
        sorted(SECTION_KEYS_V3.iter().map(|key| key.to_string()).collect())
    );
    assert_eq!(
        required("/$defs/metadata_label/enum"),
        sorted(
            METADATA_LABELS_V4
                .iter()
                .map(|label| label.to_string())
                .collect()
        )
    );
    assert_eq!(METADATA_LABELS_V4.len(), METADATA_LABELS.len() + 1);
    assert_eq!(METADATA_LABELS_V4[12], "unknown");
}

// ==================== F16 (7.05 PQC): parameter-set metadata ====================

/// F16 RED: a parameter set beside partial-error neighbors establishes
/// from its own slot evidence only, on OK and on every partial-result
/// RV (`CKR_ATTRIBUTE_SENSITIVE`, `CKR_ATTRIBUTE_TYPE_INVALID`,
/// `CKR_BUFFER_TOO_SMALL`); the unreadable neighbor records
/// Unavailable without poisoning the use, and the sign proves its
/// `ml_dsa_65` row. The error twin (a failed GET) establishes nothing
/// anywhere and the use rows under the honest `unknown` label. Wire kinds and
/// field indexes stay numeric (kind 7, field 6): no new-variant
/// reference, so this compiles before GREEN and fails before GREEN
/// at journal encode/decode of the kind-7 cells (`paired END
/// decodes` in harness admission); the establishment/proved-row
/// assertions bite post-admission.
#[test]
fn pqc_parameter_set_partial_error_preserves_neighbors() {
    use crate::key_operation_projection::ObsStatus;
    use crate::key_operation_projection::producer::commit;
    use crate::semantics_key_use::KeyUseReducer;
    use crate::semantics_objects::QueryStatus;

    const CKM_ML_DSA: u64 = 0x1d;
    const CLASS_PRIVATE: (u8, u8, u16) = (1, 1, 3);
    const KEY_TYPE_ML_DSA: (u8, u8, u16) = (2, 1, 0x4a);
    const PARAM_SET_65: (u8, u8, u16) = (7, 1, 2);
    const MODBITS_UNREADABLE: (u8, u8, u16) = (5, 3, 0);
    for (name, rv) in [
        ("OK", CkRv::OK.0),
        ("ATTRIBUTE_SENSITIVE", CkRv::ATTRIBUTE_SENSITIVE.0),
        ("ATTRIBUTE_TYPE_INVALID", CkRv::ATTRIBUTE_TYPE_INVALID.0),
        ("BUFFER_TOO_SMALL", CkRv::BUFFER_TOO_SMALL.0),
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
        let get = ShapedS1 {
            getattr_cells: vec![
                CLASS_PRIVATE,
                KEY_TYPE_ML_DSA,
                PARAM_SET_65,
                MODBITS_UNREADABLE,
            ],
            ..ShapedS1::shaped("C_GetAttributeValue", rv, 0, 0)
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
            &ShapedS1::shaped("C_SignInit", CkRv::OK.0, CKM_ML_DSA, init_capture()),
        );
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        );
        let key = scene.model.project().objects[0].id;
        let flags = scene
            .model
            .key_metadata_flags(key)
            .expect("key view exists");
        assert!(flags.is_established(0), "{name}: Class established");
        assert!(flags.is_established(1), "{name}: PQC key type established");
        assert!(flags.is_established(6), "{name}: parameter set established");
        assert!(
            !flags.is_established(4),
            "{name}: the unreadable neighbor establishes nothing"
        );
        let view = scene.model.project().objects[0].clone();
        assert_eq!(
            view.queries[4],
            QueryStatus::Unavailable,
            "{name}: the neighbor query is recorded"
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            (committed.status, committed.reason),
            (ObsStatus::Populated, "none"),
            "{name}"
        );
        let row = committed
            .key_operations
            .iter()
            .find(|row| row.category == "sign");
        let row = row.unwrap_or_else(|| panic!("{name}: the sign proves its row"));
        assert_eq!(row.metadata_at_use, "ml_dsa_65", "{name}");
        assert_eq!((row.role, row.completed), ("key", 1), "{name}");
        assert!(
            committed.unknown_key_operations.is_empty(),
            "{name}: no unknown rows: {:?}",
            committed.unknown_key_operations
        );
    }
    // Error twin: a failed GET establishes nothing; the use rows under
    // the honest `unknown` label exactly once.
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
    let failed = ShapedS1 {
        getattr_cells: vec![CLASS_PRIVATE, KEY_TYPE_ML_DSA, PARAM_SET_65],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::FUNCTION_FAILED.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &failed,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, CKM_ML_DSA, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let key = scene.model.project().objects[0].id;
    let flags = scene
        .model
        .key_metadata_flags(key)
        .expect("key view exists");
    assert!(
        !flags.is_established(0) && !flags.is_established(1) && !flags.is_established(6),
        "a failed GET establishes nothing"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        unknown_metadata_rows(&committed),
        vec![("sign", 1)],
        "no label without establishment: the use rows under unknown metadata exactly once"
    );
    assert_eq!(committed.key_operations.len(), 1);
    assert!(committed.unknown_key_operations.is_empty());
}

/// F16: the v5 schema file mirrors the frozen contract tables: same
/// section keys as v3/v4, the version constant 5, the metadata enum
/// extended by exactly the eighteen PQC labels, both metadata-block
/// shapes extended by exactly `parameter_set`, and the key-type enum
/// extended by exactly the three PQC codes. Every `PqcCode` renders
/// its label, and the v5 trigger agrees with the table on all 31
/// labels.
#[test]
fn key_operation_schema_v5_pins_pqc_metadata_contract() {
    use crate::key_operation_projection::contract::{
        METADATA_KEYS, METADATA_KEYS_V5, METADATA_LABELS_V4, METADATA_LABELS_V5, SECTION_KEYS_V3,
    };
    use crate::key_operation_projection::is_pqc_metadata_label;
    use crate::semantics_key_use::metadata_label;
    use crate::semantics_objects::{KeyLabel, PqcCode};
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v5.schema.json"),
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
    assert_eq!(schema["properties"]["version"]["const"], 5);
    assert_eq!(
        required("/required"),
        sorted(SECTION_KEYS_V3.iter().map(|key| key.to_string()).collect())
    );
    assert_eq!(
        required("/$defs/metadata_label/enum"),
        sorted(
            METADATA_LABELS_V5
                .iter()
                .map(|label| label.to_string())
                .collect()
        )
    );
    assert_eq!(
        required("/$defs/metadata_block/required"),
        sorted(METADATA_KEYS_V5.iter().map(|key| key.to_string()).collect())
    );
    assert_eq!(
        required("/$defs/query_block/required"),
        sorted(METADATA_KEYS_V5.iter().map(|key| key.to_string()).collect())
    );
    assert_eq!(
        numbers("/$defs/metadata_field_key_type/properties/value/enum"),
        vec![0, 1, 2, 3, 4, 16, 31, 64, 65, 73, 74, 75],
        "key-type enum gains exactly the three PQC codes"
    );
    assert_eq!(
        numbers("/$defs/metadata_field_parameter_set/properties/value/enum"),
        (1..=12u64).collect::<Vec<_>>(),
        "parameter-set enum is exactly the CKP_* union"
    );
    // The v5 tables extend their frozen parents by exactly the PQC rows.
    assert_eq!(METADATA_LABELS_V5.len(), METADATA_LABELS_V4.len() + 18);
    assert_eq!(
        METADATA_LABELS_V5[..13].to_vec(),
        METADATA_LABELS_V4.to_vec()
    );
    assert_eq!(METADATA_KEYS_V5.len(), METADATA_KEYS.len() + 1);
    assert_eq!(METADATA_KEYS_V5[..6].to_vec(), METADATA_KEYS.to_vec());
    assert_eq!(METADATA_KEYS_V5[6], "parameter_set");
    // Every code renders its label; every v5 label past index 12 is a
    // PQC label and trips the v5 trigger; the trigger agrees with the
    // table on all 31 labels.
    let pairs: [(PqcCode, &str); 18] = [
        (PqcCode::MlDsa44, "ml_dsa_44"),
        (PqcCode::MlDsa65, "ml_dsa_65"),
        (PqcCode::MlDsa87, "ml_dsa_87"),
        (PqcCode::MlKem512, "ml_kem_512"),
        (PqcCode::MlKem768, "ml_kem_768"),
        (PqcCode::MlKem1024, "ml_kem_1024"),
        (PqcCode::SlhDsaSha2128s, "slh_dsa_sha2_128s"),
        (PqcCode::SlhDsaShake128s, "slh_dsa_shake_128s"),
        (PqcCode::SlhDsaSha2128f, "slh_dsa_sha2_128f"),
        (PqcCode::SlhDsaShake128f, "slh_dsa_shake_128f"),
        (PqcCode::SlhDsaSha2192s, "slh_dsa_sha2_192s"),
        (PqcCode::SlhDsaShake192s, "slh_dsa_shake_192s"),
        (PqcCode::SlhDsaSha2192f, "slh_dsa_sha2_192f"),
        (PqcCode::SlhDsaShake192f, "slh_dsa_shake_192f"),
        (PqcCode::SlhDsaSha2256s, "slh_dsa_sha2_256s"),
        (PqcCode::SlhDsaShake256s, "slh_dsa_shake_256s"),
        (PqcCode::SlhDsaSha2256f, "slh_dsa_sha2_256f"),
        (PqcCode::SlhDsaShake256f, "slh_dsa_shake_256f"),
    ];
    for (code, expected) in pairs {
        assert_eq!(metadata_label(KeyLabel::Pqc(code)), expected);
        assert!(METADATA_LABELS_V5.contains(&expected));
        assert!(is_pqc_metadata_label(expected));
    }
    for label in METADATA_LABELS_V5 {
        assert_eq!(
            is_pqc_metadata_label(label),
            !METADATA_LABELS_V4.contains(&label),
            "{label}"
        );
    }
}
