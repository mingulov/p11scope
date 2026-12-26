
/// G11/H9-§3: positional key receipts bind operation transitions
/// from the qualified positional join: colliding lifetimes qualify
/// distinct keys, and Wrap binds two distinct roles in input order.
#[test]
fn key_operation_key_roles_bind_transitions() {
    use crate::semantics_objects::Lifetime;

    const WRAP_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const DATA_KEY: u64 = 0xA2A2_A2A2_A2A2_A2A2;

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Receipt detail rides the typed effects; aggregate buckets
    // retain the proved associations.
    fn start_receipts(sink: &[OperationEffect]) -> Vec<crate::semantics_edge::KeyReceipt> {
        sink.iter()
            .filter_map(|effect| match effect {
                OperationEffect::Started { key_receipt, .. } => *key_receipt,
                _ => None,
            })
            .collect()
    }
    let rsa_get = |word: u64| ShapedS1 {
        input0: Some((word, 1)),
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };

    // Lifetime 1: create, label, use, destroy.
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
        &rsa_get(CREATED_KEY),
    );
    let (_, pos_init1) = drive_quantum(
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
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0),
    );
    // Lifetime 2: the same handle word, a new qualified key.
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
        &rsa_get(CREATED_KEY),
    );
    let (_, pos_init2) = drive_quantum(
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

    assert!(pos_init1 < pos_init2);
    // The Started effects carry the bound receipts: distinct keys,
    // roles and H0 positions per lifetime.
    let starts = start_receipts(&sink);
    assert_eq!(starts.len(), 2, "two completed sign operations");
    assert_ne!(
        starts[0].key, starts[1].key,
        "colliding lifetimes qualify distinct keys"
    );
    assert_eq!(starts[0].role, KeyRole::OperationKey);
    assert_eq!(starts[1].role, KeyRole::OperationKey);
    assert_eq!(starts[0].position, pos_init1);
    assert_eq!(starts[1].position, pos_init2);
    // The proved associations aggregate per lifetime key.
    let buckets: Vec<_> = keyuse.aggregates().iter().collect();
    assert_eq!(buckets.len(), 2);
    assert_ne!(buckets[0].0.object, buckets[1].0.object);
    for (bucket, counters) in &buckets {
        assert_eq!(
            (bucket.category, bucket.role, bucket.metadata),
            ("sign", "key", "rsa_2048")
        );
        assert_eq!(
            (counters.started, counters.completed, counters.active),
            (1, 1, 0)
        );
    }
    // Cross-check against the model's own qualified observations.
    let objects = &scene.model.project().objects;
    assert_eq!(objects.len(), 2);
    assert_eq!(objects[0].lifetime, Lifetime::Destroyed);
    assert_eq!(objects[1].lifetime, Lifetime::Live);
    assert_eq!(objects[0].id.as_u64(), buckets[0].0.object);
    assert_eq!(objects[1].id.as_u64(), buckets[1].0.object);
    assert_eq!(keyuse.evidence().unknown_key_rows, 0);

    // Wrap dual-reference: two keys, two distinct roles, input order.
    let create_wrap = ShapedS1 {
        result: Some(WRAP_KEY),
        ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create_wrap,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &rsa_get(WRAP_KEY),
    );
    let create_data = ShapedS1 {
        result: Some(DATA_KEY),
        ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create_data,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &rsa_get(DATA_KEY),
    );
    let wrap = ShapedS1 {
        input0: Some((WRAP_KEY, 1)),
        input1: Some((DATA_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (_, pos_wrap) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &wrap,
    );
    let direct = sink
        .iter()
        .filter_map(|effect| match effect {
            OperationEffect::DirectCompleted { key_receipts, .. } => Some(key_receipts.clone()),
            _ => None,
        })
        .find(|receipts| receipts.len() == 2)
        .expect("wrap direct effect");
    assert_eq!(direct.len(), 2);
    assert_eq!(direct[0].role, KeyRole::WrappingKey);
    assert_eq!(direct[1].role, KeyRole::WrappedKey);
    assert_eq!(direct[0].input, 0);
    assert_eq!(direct[1].input, 1);
    assert_ne!(direct[0].key, direct[1].key);
    assert_eq!(direct[0].position, pos_wrap);
    assert_eq!(direct[1].position, pos_wrap);
    // The receipts name the two created keys in input order: the
    // join minted both positions, and each role aggregates.
    let objects = &scene.model.project().objects;
    assert_eq!(objects.len(), 4);
    assert_eq!(direct[0].key, objects[2].id);
    assert_eq!(direct[1].key, objects[3].id);
    let buckets: Vec<_> = keyuse.aggregates().iter().collect();
    assert_eq!(buckets.len(), 4, "two signs plus two wrap roles");
    let wrapping = buckets
        .iter()
        .find(|(bucket, _)| bucket.role == "wrapping_key")
        .expect("wrapping role bucket");
    let wrapped = buckets
        .iter()
        .find(|(bucket, _)| bucket.role == "wrapped_object")
        .expect("wrapped role bucket");
    assert_eq!(wrapping.0.object, objects[2].id.as_u64());
    assert_eq!(wrapped.0.object, objects[3].id.as_u64());
    assert_eq!((wrapping.1.started, wrapping.1.completed), (1, 1));
    assert_eq!((wrapped.1.started, wrapped.1.completed), (1, 1));
}

/// C3: a proved later Wrap input keeps its true input position and
/// role when the earlier input is unprovable (positions come from the
/// qualified model join, never from successful-reference order); the
/// missing primary yields an unknown-key terminal while the proved
/// secondary association is retained (never promoted to primary).
/// Equal-handle inputs keep both positions with distinct roles.
#[test]
fn key_operation_partial_wrap_preserves_input_position() {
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
    // Establish an RSA label so the proved secondary is usable.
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
    // Wrap with input 0 unreadable and input 1 the proved key.
    let wrap = ShapedS1 {
        input0: Some((0, 2)),
        input1: Some((CREATED_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (_, position) = prepare_call(&mut scene, &mut staging, &wrap);
    let seal = scene.seal().expect("partial wrap quantum seals");
    assert_eq!(seal.prefix.settled().len(), 1);
    let receipts =
        keyuse.receipts_for_call(&seal, &seal.prefix.settled()[0], &scene.model, position);
    assert_eq!(receipts.len(), 1, "only input 1 proved");
    assert_eq!(
        receipts[0].input, 1,
        "position is the joined input, not reference order"
    );
    assert_eq!(receipts[0].role, KeyRole::WrappedKey);
    let (outcome, _) = staging.apply_seal(
        &seal,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let secondary = committed
        .key_operations
        .iter()
        .find(|row| row.role == "wrapped_object")
        .expect("proved secondary association retained");
    assert_eq!((secondary.started, secondary.completed), (1, 1));
    assert!(
        committed
            .key_operations
            .iter()
            .all(|row| row.role != "wrapping_key"),
        "no invented primary association: {:?}",
        committed.key_operations
    );
    let missing_primary = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "wrap" && row.reason == "unbound")
        .expect("missing primary yields an unknown-key terminal");
    assert_eq!(missing_primary.completed, 1);

    // Equal handles: both positions prove with distinct roles.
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
    let wrap = ShapedS1 {
        input0: Some((CREATED_KEY, 1)),
        input1: Some((CREATED_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (_, position) = prepare_call(&mut scene, &mut staging, &wrap);
    let seal = scene.seal().expect("equal-handle wrap quantum seals");
    let receipts =
        keyuse.receipts_for_call(&seal, &seal.prefix.settled()[0], &scene.model, position);
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].input, 0);
    assert_eq!(receipts[0].role, KeyRole::WrappingKey);
    assert_eq!(receipts[1].input, 1);
    assert_eq!(receipts[1].role, KeyRole::WrappedKey);
    assert_eq!(
        receipts[0].key, receipts[1].key,
        "same object, both positions"
    );
}

/// G11/H9-§3: association failure on effect-neutral calls records
/// unknown-key S1 with explicit evidence (never loss), and
/// requested-only metadata keeps definite operations without values.
#[test]
fn key_operation_unknown_key_and_requested_only() {
    let mut assoc_ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    // Unreadable Init input: the model explicitly leaves the join
    // unresolved, so no reference exists to associate. (Absent
    // inputs are wire-malformed for ACCESS — present positions
    // carry non-absent statuses — so unreadable is the only
    // unassociated shape.)
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let unreadable_init = ShapedS1 {
        input0: Some((0, 2)),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (facts, _) = prepare_call(&mut scene, &mut staging, &unreadable_init);
    assert_eq!(facts.function, "C_SignInit");
    let success = scene.seal().expect("quantum seals");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Unresolved { .. }
        )),
        "the model explicitly leaves the join unresolved"
    );
    assert!(
        success.effects.effects.iter().all(|effect| !matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Referenced { .. }
        )),
        "no reference to associate"
    );
    let (outcome, _) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    // Definite S1, unknown key, explicit evidence.
    assert_eq!((joint.started(), joint.completed()), (1, 1));
    assert!(keyuse.aggregates().is_empty(), "no key bound");
    assert_eq!(keyuse.evidence().unknown_key_rows, 1);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("the operation still rows unknown-key");
    assert_eq!((row.completed, row.active), (1, 0));

    // S1Only-direct: no object proof, same unknown-key row.
    let mut direct = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    feed(&mut direct, &mut sink, &c);
    let c = op("C_Sign", 7, 200);
    feed(&mut direct, &mut sink, &c);
    for effect in &sink {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    assert!(keyuse.aggregates().is_empty());
    assert_eq!(keyuse.evidence().unknown_key_rows, 1);

    // Requested-only: the GET requests Class without values; the
    // later sign operation stays definite and its row shows
    // requested-but-unestablished metadata (presence only).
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
        getattr_cells: vec![(1u8, 3u8, 0u16)],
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
    assert_eq!((joint.started(), joint.completed()), (1, 1));
    // The Started effect carries the requested-only receipt (presence
    // only); the unusable association counts unknown-key.
    let receipt = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt");
    assert_eq!(receipt.metadata.requested_count(), 1, "Class was requested");
    assert!(receipt.metadata.is_requested(0), "field 0 is Class");
    assert_eq!(
        receipt.metadata.established_count(),
        0,
        "no value ever arrived"
    );
    // Requested-only metadata never labels, but the proved key keeps
    // its per-key row under the honest `unknown` metadata label: the
    // call happened on a proved key, so its row shows (data always).
    assert_eq!(keyuse.aggregates().len(), 1, "the proved key rows");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("requested-only key keeps its row");
    assert_eq!(row.metadata_at_use, "unknown", "no guessed label");
    assert_eq!((row.completed, row.active), (1, 0));
    assert!(
        committed
            .unknown_key_operations
            .iter()
            .all(|row| !(row.category == "sign" && row.reason == "metadata_unknown")),
        "the row is not counted twice"
    );
}

/// Data always: a key GENERATED in the observed window with a
/// complete finite template (a generic-secret HMAC key, the
/// joint-throughput workload) keeps its per-key row with exact
/// counts under its established label — R2 new-site: the complete
/// creation template establishes on success, so the row carries
/// `generic_256` and the section versions v7 (inference trips on the
/// mechanism-bearing signs). No type or size is
/// guessed: incomplete triples still row `unknown`. The conflicted
/// twin keeps the strict guard: a key whose metadata conflicts
/// never rows and counts `metadata_conflicting` instead.
#[test]
fn key_operation_generated_generic_secret_key_rows_with_generic_label() {
    const GENERIC_SECRET_KEY_GEN: u64 = 0x0350;
    const SHA256_HMAC: u64 = 0x0251;
    for conflicted in [false, true] {
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let mut joint = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        // CKO_SECRET_KEY, CKK_GENERIC_SECRET, CKA_VALUE_LEN 32:
        // requested only, exactly the workload's template.
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1 {
                request_cells: vec![(1u8, 1u8, 4u16), (2u8, 1u8, 0x10u16), (4u8, 1u8, 32u16)],
                ..ShapedS1::shaped("C_GenerateKey", CkRv::OK.0, GENERIC_SECRET_KEY_GEN, 0)
            },
        );
        if conflicted {
            for value in [3u16, 4u16] {
                drive_quantum(
                    &mut scene,
                    &mut staging,
                    &mut joint,
                    &mut keyuse,
                    &mut sink,
                    &ShapedS1 {
                        getattr_cells: vec![(1u8, 1u8, value)],
                        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
                    },
                );
            }
        }
        for _ in 0..3 {
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1::shaped("C_SignInit", CkRv::OK.0, SHA256_HMAC, init_capture()),
            );
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
            );
        }
        // One generate_key plus three signs complete in S1.
        assert_eq!((joint.started(), joint.completed()), (4, 4), "{conflicted}");
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        assert_eq!(committed.status, ObsStatus::Populated);
        let object = committed
            .objects
            .iter()
            .find(|row| row.creation == Some("generate"))
            .expect("the generated key stands");
        assert_eq!(object.origin, "created");
        assert_eq!(
            object.label,
            if conflicted {
                None
            } else {
                Some("generic_256")
            },
            "R2 new-site: the complete template labels unless conflicted"
        );
        assert_eq!(object.successful_key_references, 3);
        if conflicted {
            assert!(
                committed.key_operations.is_empty(),
                "a conflicted key never rows"
            );
            let row = committed
                .unknown_key_operations
                .iter()
                .find(|row| row.category == "sign" && row.reason == "metadata_conflicting")
                .expect("the conflicted uses count conflicting");
            assert_eq!(row.completed, 3);
        } else {
            assert_eq!(committed.key_operations.len(), 1, "one per-key row");
            let row = &committed.key_operations[0];
            assert_eq!(row.object, object.object, "the row names the generated key");
            assert_eq!(row.category, "sign");
            assert_eq!(row.role, "key");
            assert_eq!(
                row.metadata_at_use, "generic_256",
                "R2 new-site: the promoted label rows"
            );
            assert_eq!(
                (row.started, row.completed, row.failed, row.active),
                (3, 3, 0, 0)
            );
            assert!(
                committed
                    .unknown_key_operations
                    .iter()
                    .all(|row| row.category != "sign"),
                "the signs are not counted twice"
            );
            let json = crate::key_operation_projection::object_observations_json(&committed);
            assert_eq!(json["version"], 7, "new-site labels stamp v7");
            assert_eq!(json["key_operations"][0]["metadata_at_use"], "generic_256");
        }
    }
}

/// DEMO-4 late attach: a key first observed through FIND (its lookup
/// and any session/login happened before attach) that signs after
/// attach must keep a per-key row even though its type/size were
/// never established: the row carries the object id with metadata
/// `unknown`, i.e. type unknown (not established while observed),
/// never a guessed label and never a dropped row. A sibling key whose type
/// is later established by an already-observed
/// `C_GetAttributeValue` keeps its exact label in the same capture.
#[test]
fn key_operation_first_observed_key_rows_with_unknown_metadata() {
    const FIND_A: u64 = 0xC1C1_C1C1_C1C1_C1C1;
    const FIND_B: u64 = 0xC2C2_C2C2_C2C2_C2C2;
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
        &ShapedS1::shaped("C_Initialize", CkRv::OK.0, 0, 0),
    );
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
        &ShapedS1::shaped("C_FindObjectsInit", CkRv::OK.0, 0, 0),
    );
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, 0);
    find.find_handles = Some((vec![FIND_A, FIND_B], false));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &find,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_FindObjectsFinal", CkRv::OK.0, 0, 0),
    );
    // Sign with the never-queried found key (the late-attach key).
    let mut sign_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    sign_init.input0 = Some((FIND_B, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign_init,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    // The sibling's type is established by an observed attribute
    // call, then it signs with its exact label.
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.input0 = Some((FIND_A, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    let mut sign_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    sign_init.input0 = Some((FIND_A, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign_init,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    assert_eq!((joint.started(), joint.completed()), (2, 2));
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let unknown_row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .expect("first-observed key keeps a per-key row with unknown metadata");
    assert_eq!(
        (
            unknown_row.started,
            unknown_row.completed,
            unknown_row.active
        ),
        (1, 1, 0)
    );
    let object = committed
        .objects
        .iter()
        .find(|row| row.object == unknown_row.object)
        .expect("the row's object stands");
    assert_eq!(object.origin, "first_observed");
    assert_eq!(object.label, None, "no type is guessed");
    let labelled = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use == "rsa_2048")
        .expect("established sibling keeps its exact label");
    assert_eq!((labelled.started, labelled.completed), (1, 1));
    assert_ne!(labelled.object, unknown_row.object);
    assert!(
        committed
            .unknown_key_operations
            .iter()
            .all(|row| !(row.category == "sign" && row.reason == "metadata_unknown")),
        "the attributed sign is not double-counted in the unknown bucket"
    );
    // The JSON section carries the new label under its new version.
    let json = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(
        json["version"], 7,
        "unknown metadata rows stamp v7 (inferred families present)"
    );
    assert!(
        json["key_operations"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["metadata_at_use"] == "unknown"),
        "JSON row carries the unknown metadata label"
    );
}

/// N2: metadata freezes in the positional model receipt at the
/// join: a receipt assembled after routing delay (the model learned
/// an RSA label after the Init settled) carries no label — delay
/// cannot backfill an earlier use. Conflict/attribution state
/// freezes the same way.
#[test]
fn key_operation_delayed_receipt_does_not_backfill_metadata() {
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
    // The Init settles with no metadata established.
    let (_, pos_init) = prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let earlier = scene.seal().expect("init quantum seals");
    assert_eq!(earlier.prefix.settled().len(), 1);
    let (outcome, _) = staging.apply_seal(
        &earlier,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    // Routing delay: the model learns a full RSA label afterwards.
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
    let objects = &scene.model.project().objects;
    assert_eq!(objects.len(), 1);
    assert!(objects[0].label.is_some(), "non-vacuous: the GET landed");
    // The delayed receipt for the earlier Init carries no label.
    let receipts = keyuse.receipts_for_call(
        &earlier,
        &earlier.prefix.settled()[0],
        &scene.model,
        pos_init,
    );
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].label, None,
        "delay cannot backfill the earlier use"
    );
    assert_eq!(receipts[0].metadata.established_count(), 0);
    assert_eq!(receipts[0].input, 0);
}
