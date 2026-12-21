
/// Item 4: decapsulation mints its output object with the
/// decapsulate creation family (mirror of item 3).
#[test]
fn key_operation_kem_decapsulate_mints_output_object() {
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
        &ShapedS1::shaped("C_DecapsulateKey", CkRv::OK.0, 0x17, kem_decap_capture()),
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
    for receipt in direct_receipts(&sink) {
        assert_eq!(receipt.input, 0, "output carries no role");
    }
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let output_row = committed
        .objects
        .iter()
        .find(|row| row.creation == Some("decapsulate"))
        .expect("decapsulate creation family published");
    assert_eq!(output_row.origin, "created");
    // Collision refusal mirrors encapsulation.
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
        ..ShapedS1::shaped("C_DecapsulateKey", CkRv::OK.0, 0x17, kem_decap_capture())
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
        committed
            .gaps
            .iter()
            .any(|row| row.reason == "output_collision"),
        "the collision names its gap"
    );
}

/// Item 5 (M2, as superseded by the approved F16 contract for labelled
/// inputs): this scene establishes the ML-KEM key type with no
/// parameter set, so no usable label can form and the genuine ML-KEM
/// input completes into its per-key row under the honest `unknown`
/// label; no labelled row appears for either KEM category and the
/// unknown summaries stay empty. Labelled inputs do row proved — see
/// `key_operation_kem_labelled_input_rows_proved`.
#[test]
fn key_operation_kem_labelled_row_needs_m1a() {
    for name in ["C_EncapsulateKey", "C_DecapsulateKey"] {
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
        let capture = if name == "C_EncapsulateKey" {
            kem_encap_capture()
        } else {
            kem_decap_capture()
        };
        drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture),
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            committed
                .key_operations
                .iter()
                .all(|row| row.metadata_at_use == "unknown"),
            "{name}: no label, so no labelled ML-KEM row"
        );
        assert_eq!(
            committed.key_operations.len() + committed.unknown_key_operations.len(),
            1,
            "{name}: the terminal counts exactly once"
        );
        // Unknown metadata is not a proved row by another name: the
        // frozen pre-PQC vocabulary stays at 12 labels (the eighteen
        // PQC labels live in the versioned v5 table).
        assert_eq!(
            crate::key_operation_projection::contract::METADATA_LABELS.len(),
            12
        );
    }
}

/// Item 6: the M2 positive. Each function completes one per-key row
/// under the honest `unknown` label and no unknown summary; the
/// conflict twin uses metadata_conflicting; the receipt-less twin
/// retains role_unavailable.
#[test]
fn key_operation_kem_unknown_row_terminal() {
    for (name, category, capture) in [
        ("C_EncapsulateKey", "encapsulate", kem_encap_capture()),
        ("C_DecapsulateKey", "decapsulate", kem_decap_capture()),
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
            &kem_mlkem_get(CREATED_KEY),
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
            unknown_metadata_rows(&committed),
            vec![(category, 1)],
            "{name}: one per-key row under unknown metadata, no label"
        );
        assert!(committed.unknown_key_operations.is_empty(), "{name}");
        // Parsed keys and counters, not JSON byte order: the row
        // equation holds on the typed row.
        let row = &committed.key_operations[0];
        assert_eq!(row.unit, "operations");
        assert_eq!(
            (
                row.started,
                row.failed,
                row.cancelled,
                row.unknown,
                row.active
            ),
            (1, 0, 0, 0, 0)
        );
    }
}

/// Item 7: BUFFER_TOO_SMALL invents nothing on either function: no
/// input use, no output creation, no DirectCompleted. S1 observes
/// the failed API call without completing an operation.
#[test]
fn key_operation_kem_buffer_too_small_invents_nothing() {
    for (name, category, capture) in [
        ("C_EncapsulateKey", "encapsulate", kem_encap_capture()),
        ("C_DecapsulateKey", "decapsulate", kem_decap_capture()),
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
        let (started, completed) = (joint.started(), joint.completed());
        let failed = ShapedS1 {
            kem_result: Some((0, 7)),
            ..ShapedS1::shaped(name, CkRv::BUFFER_TOO_SMALL.0, 0x17, capture)
        };
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &failed,
        );
        assert!(
            referenced_effects(&success).is_empty(),
            "{name}: no input use"
        );
        assert!(
            success.effects.effects.iter().all(|effect| !matches!(
                effect,
                crate::semantics_objects::ObjectEffect::Created { .. }
            )),
            "{name}: no output creation"
        );
        assert!(
            !sink.iter().any(|effect| matches!(
                effect,
                OperationEffect::DirectCompleted { category: direct, .. }
                    if *direct == category
            )),
            "{name}: failed directs emit no DirectCompleted"
        );
        // S1 accounting: the failed call completes no operation.
        assert_eq!((joint.started(), joint.completed()), (started, completed));
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            !committed
                .key_operations
                .iter()
                .any(|row| row.category == category)
                && !committed
                    .unknown_key_operations
                    .iter()
                    .any(|row| row.category == category),
            "{name}: no terminal, no row"
        );
        assert!(
            !committed
                .objects
                .iter()
                .any(|row| row.creation == Some(category)),
            "{name}: no creation published"
        );
    }
}

/// Item 8: invalid-handle returns end exactly the one established
/// input's access on both functions and both RVs; unrelated views
/// stay live; nothing is first-observed or created.
#[test]
fn key_operation_kem_bad_handle_ends_input_access() {
    use crate::semantics_objects::Lifetime;
    for (name, capture) in [
        ("C_EncapsulateKey", kem_encap_capture()),
        ("C_DecapsulateKey", kem_decap_capture()),
    ] {
        for rv in [CkRv::KEY_HANDLE_INVALID.0, CkRv::OBJECT_HANDLE_INVALID.0] {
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
            const OTHER_KEY: u64 = 0xC0C0_C0C0_C0C0_C0C0;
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
            let bad = ShapedS1 {
                kem_result: Some((0, 7)),
                ..ShapedS1::shaped(name, rv, 0x17, capture)
            };
            let (_, _, success) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &bad,
            );
            assert!(
                referenced_effects(&success).is_empty(),
                "{name} {rv:#x}: no input use"
            );
            let views = scene.model.project().objects;
            assert_eq!(views.len(), 2, "{name} {rv:#x}: nothing minted");
            let ended = views
                .iter()
                .filter(|view| matches!(view.lifetime, Lifetime::AccessEnded(_)))
                .count();
            assert_eq!(ended, 1, "{name} {rv:#x}: exactly one access ended");
            let live = views
                .iter()
                .filter(|view| matches!(view.lifetime, Lifetime::Live))
                .count();
            assert_eq!(live, 1, "{name} {rv:#x}: unrelated view stays live");
        }
    }
}

/// Item 9: PENDING freezes no KEM use and creates nothing; each
/// named ambiguous RV lands its gap; session-invalid closes the
/// proven session with SessionContradiction. No result-cell read
/// happens on any of these paths (adapter pins).
#[test]
fn key_operation_kem_pending_and_ambiguous_gaps() {
    use crate::semantics_objects::ObjectEffect;
    for (name, capture) in [
        ("C_EncapsulateKey", kem_encap_capture()),
        ("C_DecapsulateKey", kem_decap_capture()),
    ] {
        // PENDING: uncertainty preserved (DeferredMinted), no use, no
        // creation, no receipt.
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
        let pending = ShapedS1 {
            kem_result: Some((0, 7)),
            ..ShapedS1::shaped(name, CkRv::PENDING.0, 0x17, capture)
        };
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &pending,
        );
        assert!(
            success
                .effects
                .effects
                .iter()
                .any(|effect| matches!(effect, ObjectEffect::DeferredMinted { .. })),
            "{name}: pending uncertainty preserved"
        );
        assert!(
            referenced_effects(&success).is_empty(),
            "{name}: PENDING freezes no use"
        );
        assert!(
            success
                .effects
                .effects
                .iter()
                .all(|effect| !matches!(effect, ObjectEffect::Created { .. })),
            "{name}: PENDING creates nothing"
        );
        assert!(direct_receipts(&sink).is_empty());
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            committed
                .gaps
                .iter()
                .any(|row| row.reason == "pending_result_unavailable"),
            "{name}: the pending gap lands"
        );
        // Each named ambiguous RV: nothing but its gap.
        // (CRYPTOKI_NOT_INITIALIZED is not ambiguous: unseen
        // finalize contradicts, asserted separately below.)
        for rv in [
            CkRv::GENERAL_ERROR.0,
            CkRv::DEVICE_ERROR.0,
            CkRv::DEVICE_MEMORY.0,
            CkRv::DEVICE_REMOVED.0,
            CkRv::TOKEN_NOT_PRESENT.0,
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
            let ambiguous = ShapedS1 {
                kem_result: Some((0, 7)),
                ..ShapedS1::shaped(name, rv, 0x17, capture)
            };
            let (_, _, success) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ambiguous,
            );
            assert!(
                referenced_effects(&success).is_empty(),
                "{name} {rv:#x}: no input use"
            );
            assert!(direct_receipts(&sink).is_empty());
            let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
            assert!(
                committed
                    .gaps
                    .iter()
                    .any(|row| row.reason == "ambiguous_outcome"),
                "{name} {rv:#x}: the ambiguity gap lands"
            );
            assert!(
                !committed
                    .objects
                    .iter()
                    .any(|row| row.creation.is_some() && row.creation != Some("create")),
                "{name} {rv:#x}: no creation published"
            );
        }
        // CRYPTOKI_NOT_INITIALIZED contradicts with unseen
        // finalize (generic finalize semantics, not ambiguity).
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
        let uninit = ShapedS1 {
            kem_result: Some((0, 7)),
            ..ShapedS1::shaped(name, CkRv::CRYPTOKI_NOT_INITIALIZED.0, 0x17, capture)
        };
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &uninit,
        );
        assert!(
            referenced_effects(&success).is_empty(),
            "{name}: no input use"
        );
        assert!(direct_receipts(&sink).is_empty());
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            committed
                .gaps
                .iter()
                .any(|row| row.reason == "unseen_finalize"),
            "{name}: the finalize contradiction lands"
        );
    }
}

/// Item 9 twin: session-invalid KEM returns close the proven live
/// session with SessionContradiction before the creation arm runs;
/// the call uses and creates nothing.
#[test]
fn key_operation_kem_session_invalid_contradicts_session() {
    for (name, capture) in [
        ("C_EncapsulateKey", kem_encap_capture()),
        ("C_DecapsulateKey", kem_decap_capture()),
    ] {
        for rv in [CkRv::SESSION_CLOSED.0, CkRv::SESSION_HANDLE_INVALID.0] {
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
            assert_eq!(scene.model.project().sessions.len(), 1);
            let invalid = ShapedS1 {
                kem_result: Some((0, 7)),
                ..ShapedS1::shaped(name, rv, 0x17, capture)
            };
            let (_, _, success) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &invalid,
            );
            assert!(
                referenced_effects(&success).is_empty(),
                "{name} {rv:#x}: no input use"
            );
            assert!(
                success.effects.effects.iter().any(|effect| matches!(
                    effect,
                    crate::semantics_objects::ObjectEffect::SessionEnded {
                        end: crate::semantics_objects::SessionEnd::Uncertain(
                            crate::semantics_objects::ObjectGap::SessionContradiction
                        ),
                        ..
                    }
                )),
                "{name} {rv:#x}: the contradiction ends the session"
            );
            let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
            assert_eq!(
                committed.sessions.len(),
                1,
                "{name} {rv:#x}: the session row survives"
            );
            assert_eq!(
                committed.sessions[0].status, "lost",
                "{name} {rv:#x}: the proven session closed"
            );
        }
    }
}

/// Item 9 twin: no KEM deferred positive. A PENDING KEM origin
/// mints its uncertainty record, but completion redeems no
/// reference and reuses no pointer: the frozen inputs are unproven,
/// never positive.
#[test]
fn key_operation_kem_no_deferred_positive() {
    use crate::semantics_objects::ObjectEffect;
    for (name, capture) in [
        ("C_EncapsulateKey", kem_encap_capture()),
        ("C_DecapsulateKey", kem_decap_capture()),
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
        let (_, _) = prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1 {
                kem_result: Some((0, 7)),
                ..ShapedS1::shaped(name, CkRv::PENDING.0, 0x17, capture)
            },
        );
        let success = scene.seal().expect("pending quantum seals");
        let ticket = success
            .effects
            .effects
            .iter()
            .find_map(|effect| match effect {
                ObjectEffect::DeferredMinted { call } => Some(*call),
                _ => None,
            })
            .expect("PENDING KEM mints its uncertainty record");
        assert_eq!(scene.model.project().usage.deferred_origins, 1);
        let redeemed = scene
            .model
            .redeem_deferred(ticket)
            .expect("live record redeems once");
        assert!(
            !redeemed
                .effects
                .iter()
                .any(|effect| matches!(effect, ObjectEffect::Referenced { .. })),
            "{name}: completion redeems no reference"
        );
        assert_eq!(scene.model.project().usage.deferred_origins, 0);
        assert!(
            scene.model.redeem_deferred(ticket).is_none(),
            "{name}: removal is the once-token; no pointer reuse"
        );
    }
}

/// Item 10: the encapsulation query corner. A null or unavailable
/// entry ciphertext-pointer decision refuses input-use inference
/// and new object authority even for CKR_OK with a readable nonzero
/// sentinel; the healthy non-null owned call is the twin. The NULL
/// corner is a length query (no S1 operation, no terminal, no row);
/// the other corners still complete in S1 with a partitioned row.
#[test]
fn key_operation_kem_query_corner_refuses_use_and_output() {
    // Null and unreadable OUTPUT decisions (plus a missing marker)
    // all refuse: no reference, no creation, no receipt.
    for capture in [
        kem_query_capture(),
        capture::MECHANISM_VALUE | capture::OUTPUT_UNREADABLE,
        capture::MECHANISM_VALUE,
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
        let before = scene.model.project().objects.len();
        let s1_before = (joint.started(), joint.completed());
        let query = ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, capture);
        let (_, _, success) = drive_kem_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &query,
        );
        assert!(
            referenced_effects(&success).is_empty(),
            "capture {capture:#x}: no input-use inference"
        );
        assert_eq!(
            scene.model.project().objects.len(),
            before,
            "capture {capture:#x}: the nonzero sentinel mints nothing"
        );
        assert!(direct_receipts(&sink).is_empty());
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert!(
            committed
                .gaps
                .iter()
                .any(|row| row.reason == "result_protocol_unavailable"),
            "capture {capture:#x}: the refused protocol names its gap"
        );
        // The completed S1 terminal still partitions role_unavailable:
        // observed but unbound, never a key use — except the NULL
        // corner, a length query with no terminal at all.
        let unknown: Vec<_> = committed
            .unknown_key_operations
            .iter()
            .map(|row| (row.category, row.reason, row.completed))
            .collect();
        if capture == kem_query_capture() {
            assert!(
                unknown.is_empty(),
                "capture {capture:#x}: a query partitions no row"
            );
            assert_eq!(
                (joint.started(), joint.completed()),
                s1_before,
                "capture {capture:#x}: S1 counts no query"
            );
        } else {
            assert_eq!(
                unknown,
                vec![("encapsulate", "role_unavailable", 1)],
                "capture {capture:#x}"
            );
            // S1 still completes the observed successful call: S1
            // accounting is unchanged by the object refusal.
            assert_eq!(
                (joint.started(), joint.completed()),
                (s1_before.0 + 1, s1_before.1 + 1),
                "capture {capture:#x}: S1 completes the refused call"
            );
        }
    }
    // Healthy twin: the non-null owned call uses and creates.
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
    let s1_before = (joint.started(), joint.completed());
    let (_, _, success) = drive_kem_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_EncapsulateKey", CkRv::OK.0, 0x17, kem_encap_capture()),
    );
    assert_eq!(referenced_effects(&success).len(), 1);
    assert_eq!(scene.model.project().objects.len(), 2);
    assert_eq!(
        (joint.started(), joint.completed()),
        (s1_before.0 + 1, s1_before.1 + 1),
        "S1 completes the healthy call"
    );
}

/// Item 11 (model leg): hostile input scalars never establish use.
/// Unreadable/zero/width-invalid entry words join nothing and mint
/// no input view; the narrowed width range binds no second slot.
/// (Adapter read discipline is pinned by the entry-spy tests.)
#[test]
fn key_operation_kem_hostile_input_establishes_no_use() {
    // (word, status): unreadable, zero, width-invalid. Each
    // refuses the join; no input view is first-observed. Nonzero
    // words with non-VALUE statuses never reach the model: BEGIN
    // validation refuses them first (asserted below).
    for (word, status) in [(0u64, 2u8), (0u64, 3u8), (0u64, 4u8)] {
        for (name, capture) in [
            ("C_EncapsulateKey", kem_encap_capture()),
            ("C_DecapsulateKey", kem_decap_capture()),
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
            let before = scene.model.project().objects.len();
            let hostile = ShapedS1 {
                input0: Some((word, status)),
                ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, capture)
            };
            let (_, _, success) = drive_kem_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &hostile,
            );
            assert!(
                referenced_effects(&success).is_empty(),
                "{name} status {status}: no input reference"
            );
            // Only the independently observed output may mint: the
            // hostile input word first-observes no view.
            let views = scene.model.project().objects;
            assert!(
                views.len() <= before + 1,
                "{name} status {status}: no input view invented"
            );
            assert!(
                !views.iter().any(|view| {
                    view.origin == crate::semantics_objects::ViewOrigin::FirstObserved
                }),
                "{name} status {status}: hostile input claims no identity"
            );
            let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
            assert!(
                committed
                    .gaps
                    .iter()
                    .any(|row| row.reason == "unproven_input"),
                "{name} status {status}: the failed join names its gap"
            );
        }
    }
    // A nonzero word with a non-VALUE status refuses BEGIN decode:
    // hostile scalars never reach the join.
    let descriptors = publish_object_descriptors();
    let probe = JointScene::new();
    for (index, name) in ["C_EncapsulateKey", "C_DecapsulateKey"]
        .into_iter()
        .enumerate()
    {
        for status in [2u8, 3u8, 4u8] {
            let call = ShapedS1 {
                input0: Some((0x1234, status)),
                ..ShapedS1::shaped(name, CkRv::OK.0, 0x17, kem_encap_capture())
            };
            let begin = begin_for_call(&probe, &call, index as u64 * 10 + status as u64);
            assert!(
                decode_journal_record(&begin, &descriptors).is_none(),
                "{name} status {status}: nonzero hostile word refuses"
            );
        }
    }
}
