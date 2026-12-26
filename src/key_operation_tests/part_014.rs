
// ==================== 6.07c: KEM roles, creation, guards ====================
//
// Corrected-contract battery (§10 items 1-20 as replaced by the
// agreement review): independent encapsulate/decapsulate ledgers
// through the real seal/reducer/projection seam. ShapedS1 injects
// already-captured facts; the adapter read-spies (object_flow KEM
// tests) prove forbidden addresses are avoided.

/// Healthy encapsulate S1 capture: mechanism plus a non-null
/// ciphertext-output pointer.
fn kem_encap_capture() -> u32 {
    capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL
}

/// Healthy decapsulate S1 capture: mechanism only (arg 6 is a scalar
/// length value, never an output marker).
fn kem_decap_capture() -> u32 {
    capture::MECHANISM_VALUE
}

/// Encapsulation query S1 capture: null ciphertext-output pointer.
fn kem_query_capture() -> u32 {
    capture::MECHANISM_VALUE | capture::OUTPUT_NULL
}

/// Drive one KEM-shaped quantum and return the seal: like
/// `drive_quantum`, but the seal's model effects stay available for
/// exact Referenced/Created/gap assertions.
fn drive_kem_quantum(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    reducer: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    sink: &mut Vec<OperationEffect>,
    call: &ShapedS1,
) -> (SemanticCall, u64, SealSuccess) {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let (facts, position) = prepare_call(scene, staging, call);
    let success = scene.seal().expect("quantum seals");
    assert_eq!(success.prefix.settled().len(), 1, "{}", call.name);
    let (outcome, refused) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        reducer,
        keyuse,
        instance,
        sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
    assert_eq!(refused, 0);
    (facts, position, success)
}

fn direct_receipts(sink: &[OperationEffect]) -> Vec<crate::semantics_edge::KeyReceipt> {
    sink.iter()
        .filter_map(|effect| match effect {
            OperationEffect::DirectCompleted { key_receipts, .. } => Some(key_receipts.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn referenced_effects(success: &SealSuccess) -> Vec<crate::semantics_objects::ObjectEffect> {
    success
        .effects
        .effects
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                crate::semantics_objects::ObjectEffect::Referenced { .. }
            )
        })
        .cloned()
        .collect()
}

/// Genuine ML-KEM input establishment: class plus the ML-KEM key
/// type (73), established as a field (F16) but with no usable label:
/// no parameter set arrives in this scene. The GET lands
/// (non-vacuous) but no usable label can form.
fn kem_mlkem_get(word: u64) -> ShapedS1 {
    ShapedS1 {
        input0: Some((word, 1)),
        getattr_cells: vec![(1u8, 1u8, 2u16), (2u8, 1u8, 73u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    }
}

/// The per-key rows a commit carries under the honest `unknown`
/// metadata label: (category, completed). A valid, unconflicted,
/// proved key with no usable label rows here (data always); its
/// type/size is never guessed.
fn unknown_metadata_rows(
    committed: &crate::key_operation_projection::ObjectObservations,
) -> Vec<(&'static str, u64)> {
    committed
        .key_operations
        .iter()
        .filter(|row| row.metadata_at_use == "unknown")
        .map(|row| (row.category, row.completed))
        .collect()
}

/// Item 1: encapsulation binds its input role. One qualified
/// Referenced effect (key_use, ordinal 0); the receipt carries the
/// encapsulation role; the genuine ML-KEM input rows under the
/// honest `unknown` label (summaries stay empty); the decapsulate
/// ledger stays empty.
#[test]
fn key_operation_kem_encapsulate_binds_input_role() {
    use crate::semantics_objects::ObjectEffect;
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
        &kem_mlkem_get(CREATED_KEY),
    );
    let key = scene.model.project().objects[0].id;
    let flags = scene
        .model
        .key_metadata_flags(key)
        .expect("key view exists");
    assert!(flags.is_established(0), "the GET established Class");
    // F16 (7.05 PQC) supersedes the M2 "stays untyped" pin under the
    // 2026-11-06 owner approval: the genuine ML-KEM key type (73) now
    // establishes field 1 exactly like any classified key type. The
    // M2 no-fabrication pins below hold unchanged: without a
    // parameter set in this scene there is still no usable label, no
    // proved encapsulate row, and the same metadata_unknown summary.
    assert!(
        flags.is_established(1),
        "the GET established the PQC key type"
    );
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    let referenced = referenced_effects(&success);
    assert_eq!(referenced.len(), 1, "one qualified input reference");
    match &referenced[0] {
        ObjectEffect::Referenced {
            key_use,
            input,
            label,
            attribution_valid,
            ..
        } => {
            assert!(key_use, "encapsulation input is a key use");
            assert_eq!(*input, Some(0));
            assert_eq!(*label, None, "no fabricated established label");
            assert!(attribution_valid);
        }
        other => panic!("expected Referenced, got {other:?}"),
    }
    let receipts = direct_receipts(&sink);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].role, KeyRole::EncapsulationKey);
    assert_eq!(receipts[0].input, 0);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        unknown_metadata_rows(&committed),
        vec![("encapsulate", 1)],
        "the genuine ML-KEM input rows under unknown metadata, no label"
    );
    assert!(committed.unknown_key_operations.is_empty());
    assert!(
        !committed
            .unknown_key_operations
            .iter()
            .any(|row| row.category == "decapsulate")
            && !committed
                .key_operations
                .iter()
                .any(|row| row.category == "decapsulate"),
        "decapsulate ledger untouched"
    );
    // The key use counted on the input object row exactly once
    // (the GET reference plus the KEM reference).
    let input_row = committed
        .objects
        .iter()
        .find(|row| row.successful_key_references == 1)
        .expect("one key use on the input");
    assert_eq!(input_row.successful_references, 2);
}

/// Item 1 twins: receipt-less and unproved encapsulation stays
/// `role_unavailable` — S1Only, zero and unreadable inputs bind no
/// receipt and prove nothing.
#[test]
fn key_operation_kem_encapsulate_unproved_twins() {
    // S1Only direct: no receipt exists, so the terminal partitions
    // role_unavailable while S1 completes.
    let mut assoc_ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(4);
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut call = op("C_EncapsulateKey", 9, 700_000);
    call.mechanism = 0x17;
    for effect in feed(&mut edge, &mut sink, &call) {
        keyuse.observe_effect_from_stage(instance, &effect, Some(&mut assoc_ledger), None, None);
    }
    assert_eq!((edge.started(), edge.completed()), (1, 1));
    assert!(keyuse.aggregates().is_empty());
    let s1only = JointStaging::select_s1_only();
    let scene = JointScene::new();
    let committed = commit(1, &[&s1only], &scene.model.project(), &keyuse);
    let unknown: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    assert_eq!(unknown, vec![("encapsulate", "role_unavailable", 1)]);
    // Zero and unreadable Joint inputs join nothing: the completed
    // S1 operation partitions role_unavailable with an unproven-input
    // gap. The independently observed output still mints (the tuple
    // stays incomplete: no input is invented for it).
    for (word, status) in [(0u64, 3u8), (0u64, 2u8)] {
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
        let kem = ShapedS1 {
            input0: Some((word, status)),
            ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
        };
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &kem,
        );
        assert!(
            referenced_effects(&success).is_empty(),
            "status {status}: no input reference"
        );
        assert!(direct_receipts(&sink).is_empty());
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        let unknown: Vec<_> = committed
            .unknown_key_operations
            .iter()
            .map(|row| (row.category, row.reason, row.completed))
            .collect();
        assert_eq!(
            unknown,
            vec![("encapsulate", "role_unavailable", 1)],
            "status {status}"
        );
        assert!(
            committed
                .gaps
                .iter()
                .any(|row| row.reason == "unproven_input"),
            "status {status}: the failed join names its gap"
        );
        assert!(
            committed
                .objects
                .iter()
                .any(|row| row.creation == Some("encapsulate")),
            "status {status}: the observed output still mints"
        );
    }
}

/// Item 1 twins: conflicting metadata partitions
/// `metadata_conflicting`; a bound receipt with invalid attribution
/// can never prove a row.
#[test]
fn key_operation_kem_conflict_and_attribution_twins() {
    // Conflicting Class across two GETs: the bound encapsulation
    // receipt partitions metadata_conflicting.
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
    for value in [3u16, 4u16] {
        let get = ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, value)],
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
    }
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    assert_eq!(referenced_effects(&success).len(), 1);
    let receipts = direct_receipts(&sink);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].role, KeyRole::EncapsulationKey);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(committed.key_operations.is_empty());
    let unknown: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    assert_eq!(unknown, vec![("encapsulate", "metadata_conflicting", 1)]);
    // Invalid attribution never proves: a bound KEM receipt with a
    // usable label but invalid attribution partitions unknown.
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
    let (_, _, tiny_success) = drive_kem_quantum(
        &mut tiny,
        &mut tiny_staging,
        &mut tiny_edge,
        &mut tiny_keyuse,
        &mut tiny_sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    assert_eq!(referenced_effects(&tiny_success).len(), 1);
    // Rebuild the real direct effect with invalidated attribution
    // (strip_receipts idiom: OperationId has no test constructor).
    let rebuilt: Vec<OperationEffect> = tiny_sink
        .iter()
        .filter(|effect| matches!(effect, OperationEffect::DirectCompleted { .. }))
        .filter(|effect| direct(effect).1 == "encapsulate")
        .map(|effect| match effect {
            OperationEffect::DirectCompleted {
                id,
                category,
                mechanism,
                key_receipts,
                origin,
                length,
                fresh_view,
                internal,
            } => {
                let mut receipts = key_receipts.clone();
                assert_eq!(receipts.len(), 1);
                receipts[0].attribution_valid = false;
                OperationEffect::DirectCompleted {
                    id: *id,
                    category,
                    mechanism: *mechanism,
                    key_receipts: receipts,
                    origin: origin.clone(),
                    length: *length,
                    fresh_view: *fresh_view,
                    internal: *internal,
                }
            }
            other => panic!("expected DirectCompleted, got {other:?}"),
        })
        .collect();
    assert_eq!(rebuilt.len(), 1);
    let mut fresh_keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    for effect in &rebuilt {
        fresh_keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    let tiny_keyuse = fresh_keyuse;
    let committed = commit(2, &[&tiny_staging], &tiny.model.project(), &tiny_keyuse);
    assert!(
        committed.key_operations.is_empty(),
        "invalid attribution proves no row"
    );
    let unknown: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed))
        .collect();
    assert_eq!(unknown, vec![("encapsulate", "metadata_unknown", 1)]);
}

/// Finding 6 (supported-label attribution twin): with a supported
/// usable label established, the otherwise identical valid receipt
/// proves its row — changing ONLY attribution_valid partitions
/// unknown. Both KEM functions. (Genuine ML-KEM unknown-metadata
/// controls stay separate in the item-1/2 role tests.)
#[test]
fn key_operation_kem_supported_label_attribution_twins() {
    use crate::semantics_edge::KeyRole;
    for (name, capture, category, role) in [
        (
            "C_EncapsulateKey",
            kem_encap_capture(),
            "encapsulate",
            KeyRole::EncapsulationKey,
        ),
        (
            "C_DecapsulateKey",
            kem_decap_capture(),
            "decapsulate",
            KeyRole::DecapsulationKey,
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
                getattr_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x1Fu16), (4u8, 1u8, 32u16)],
                ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
            },
        );
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture),
        );
        assert_eq!(referenced_effects(&success).len(), 1);
        // The valid receipt carries the role and a supported label,
        // and proves its row.
        let kem_effects: Vec<&OperationEffect> = sink
            .iter()
            .filter(|effect| matches!(effect, OperationEffect::DirectCompleted { .. }))
            .filter(|effect| direct(effect).1 == category)
            .collect();
        assert_eq!(kem_effects.len(), 1);
        match kem_effects[0] {
            OperationEffect::DirectCompleted { key_receipts, .. } => {
                assert_eq!(key_receipts.len(), 1);
                assert_eq!(key_receipts[0].role, role);
                assert!(
                    key_receipts[0].label.is_some(),
                    "supported label established"
                );
                assert!(key_receipts[0].attribution_valid);
            }
            other => panic!("expected DirectCompleted, got {other:?}"),
        }
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(
            committed.key_operations.len(),
            1,
            "the valid receipt proves"
        );
        assert_eq!(committed.key_operations[0].metadata_at_use, "aes_256");
        // Rebuild the identical effect with ONLY attribution flipped:
        // the same supported label now partitions unknown.
        let rebuilt: Vec<OperationEffect> = sink
            .iter()
            .filter(|effect| matches!(effect, OperationEffect::DirectCompleted { .. }))
            .filter(|effect| direct(effect).1 == category)
            .map(|effect| match effect {
                OperationEffect::DirectCompleted {
                    id,
                    category,
                    mechanism,
                    key_receipts,
                    origin,
                    length,
                    fresh_view,
                    internal,
                } => {
                    let mut receipts = key_receipts.clone();
                    assert_eq!(receipts.len(), 1);
                    assert!(
                        receipts[0].label.is_some(),
                        "the flip changes only attribution, not the label"
                    );
                    receipts[0].attribution_valid = false;
                    OperationEffect::DirectCompleted {
                        id: *id,
                        category,
                        mechanism: *mechanism,
                        key_receipts: receipts,
                        origin: origin.clone(),
                        length: *length,
                        fresh_view: *fresh_view,
                        internal: *internal,
                    }
                }
                other => panic!("expected DirectCompleted, got {other:?}"),
            })
            .collect();
        assert_eq!(rebuilt.len(), 1);
        let mut fresh_keyuse = KeyUseReducer::new();
        let mut assoc_ledger = StagingLedger::new();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
        for effect in &rebuilt {
            fresh_keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
        }
        let committed = commit(2, &[&staging], &scene.model.project(), &fresh_keyuse);
        assert!(
            committed.key_operations.is_empty(),
            "invalid attribution proves no row"
        );
        let unknown: Vec<_> = committed
            .unknown_key_operations
            .iter()
            .map(|row| (row.category, row.reason, row.completed))
            .collect();
        assert_eq!(unknown, vec![(category, "metadata_unknown", 1)]);
    }
}

/// Item 2: decapsulation binds its input role (mirror of item 1);
/// the encapsulate ledger stays empty.
#[test]
fn key_operation_kem_decapsulate_binds_input_role() {
    use crate::semantics_objects::ObjectEffect;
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
        &kem_mlkem_get(CREATED_KEY),
    );
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_DecapsulateKey", CkRv::OK.0, 0x17, kem_decap_capture()),
    );
    let referenced = referenced_effects(&success);
    assert_eq!(referenced.len(), 1, "one qualified input reference");
    match &referenced[0] {
        ObjectEffect::Referenced {
            key_use,
            input,
            label,
            ..
        } => {
            assert!(key_use, "decapsulation input is a key use");
            assert_eq!(*input, Some(0));
            assert_eq!(*label, None, "no fabricated established label");
        }
        other => panic!("expected Referenced, got {other:?}"),
    }
    let receipts = direct_receipts(&sink);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].role, KeyRole::DecapsulationKey);
    assert_eq!(receipts[0].input, 0);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        unknown_metadata_rows(&committed),
        vec![("decapsulate", 1)],
        "the input rows under unknown metadata, no label"
    );
    assert!(committed.unknown_key_operations.is_empty());
    assert!(
        !committed
            .unknown_key_operations
            .iter()
            .any(|row| row.category == "encapsulate")
            && !committed
                .key_operations
                .iter()
                .any(|row| row.category == "encapsulate"),
        "encapsulate ledger untouched"
    );
}

/// Item 3: encapsulation mints its output object with the
/// encapsulate creation family; the output carries no role and
/// starts a second operation. Twins: unrelated old-handle reuse
/// retires and mints; result==input collision refuses without
/// merging; unavailable output preserves the proved input.
#[test]
fn key_operation_kem_encapsulate_mints_output_object() {
    use crate::semantics_objects::ObjectEffect;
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
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    let created: Vec<_> = success
        .effects
        .effects
        .iter()
        .filter_map(|effect| match effect {
            ObjectEffect::Created { slot, object, .. } => Some((*slot, *object)),
            _ => None,
        })
        .collect();
    assert_eq!(created.len(), 1, "one output object minted");
    assert_eq!(created[0].0, 0, "slot 0 only; no pair sibling");
    // No receipt names the output: receipts carry input ordinals only.
    for receipt in direct_receipts(&sink) {
        assert_eq!(receipt.input, 0, "output carries no role");
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let output_row = committed
        .objects
        .iter()
        .find(|row| row.creation == Some("encapsulate"))
        .expect("encapsulate creation family published");
    assert_eq!(output_row.origin, "created");
    assert_eq!(output_row.successful_key_references, 0);
    // Exactly one terminal for the call: the input use and the
    // creation share one DirectCompleted, never two operations.
    let directs = sink
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                OperationEffect::DirectCompleted { category, .. }
                    if *category == "encapsulate"
            )
        })
        .count();
    assert_eq!(directs, 1);
}

/// Item 3 twins: unrelated reuse retires and mints; collision
/// refuses; unavailable output preserves the input.
#[test]
fn key_operation_kem_encapsulate_output_twins() {
    // Unrelated old-handle reuse: the output word names a prior
    // view that is NOT this call's input. The prior view retires
    // with HandleReuse and the output mints fresh (ordinary reuse,
    // not the input==output collision).
    const OTHER_KEY: u64 = 0xC0C0_C0C0_C0C0_C0C0;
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
    let other = ShapedS1 {
        result: Some(OTHER_KEY),
        ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &other,
    );
    assert_eq!(scene.model.project().objects.len(), 2);
    let reuse = ShapedS1 {
        kem_result: Some((OTHER_KEY, 1)),
        ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
    };
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &reuse,
    );
    assert_eq!(referenced_effects(&success).len(), 1, "input use stands");
    let views = scene.model.project().objects;
    assert_eq!(views.len(), 3, "retired view kept plus the fresh mint");
    let retired = views
        .iter()
        .filter(|view| {
            matches!(
                view.lifetime,
                crate::semantics_objects::Lifetime::Retired(
                    crate::semantics_objects::ObjectGap::HandleReuse
                )
            )
        })
        .count();
    assert_eq!(retired, 1, "the unrelated prior view retired by reuse");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(
        committed
            .objects
            .iter()
            .any(|row| row.creation == Some("encapsulate")),
        "unrelated reuse still mints"
    );
    // Collision: result word equals this call's input word. No output
    // object is created, no identities merge, the input use stands.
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
    let before = scene.model.project().objects.len();
    let collision = ShapedS1 {
        kem_result: Some((CREATED_KEY, 1)),
        ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
    };
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &collision,
    );
    assert_eq!(referenced_effects(&success).len(), 1, "input use stands");
    assert_eq!(
        scene.model.project().objects.len(),
        before,
        "collision creates no output object"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(
        !committed
            .objects
            .iter()
            .any(|row| row.creation == Some("encapsulate")),
        "no encapsulate creation published"
    );
    assert!(
        committed
            .gaps
            .iter()
            .any(|row| row.reason == "output_collision"),
        "the collision names its gap"
    );
    // The input binding still names its original view: no merge.
    assert_eq!(scene.model.project().objects.len(), before);
    // Unavailable output preserves the independently proved input:
    // the receipt binds and the unknown summary lands while the
    // output side reports unreadable.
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
    let lost = ShapedS1 {
        kem_result: Some((0, 2)),
        ..ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture())
    };
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &lost,
    );
    assert_eq!(referenced_effects(&success).len(), 1, "input use stands");
    let receipts = direct_receipts(&sink);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].role, KeyRole::EncapsulationKey);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert!(
        !committed
            .objects
            .iter()
            .any(|row| row.creation == Some("encapsulate")),
        "unreadable output mints nothing"
    );
    assert!(
        committed
            .gaps
            .iter()
            .any(|row| row.reason == "output_unreadable"),
        "the lost output names its gap"
    );
}
