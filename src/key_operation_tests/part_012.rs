
/// G29 (N1b): delivery/equivalence matrix through the registry.
/// Seal delivery replays S1-identical to the direct twin; proof-only
/// fallback preserves S1 while exposing no invented object/key facts
/// (unknown rows only, never proved); real loss preserves definite
/// completed history.
#[test]
fn key_operation_g29_delivery_equivalence_matrix() {
    // --- Seal delivery == direct twin. ---
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let mut twin = EdgeSemantics::default();
    let mut twin_sink = Vec::new();
    for shape in [&init, &sign] {
        let (facts, position) = guarded.admit_shape(shape);
        let origin = EffectOrigin::from(&facts);
        twin.observe_with_effects(&facts, &origin, &mut twin_sink);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
        ingest_call(&mut guarded.scene, shape, position);
        let seal = guarded.scene.seal().expect("quantum seals");
        assert_eq!(
            guarded.registry.deliver_joint_algorithm_seal_for_test(
                joint_id,
                &seal,
                &guarded.scene.model,
                guarded.scene.adapter.ledger_mut(),
            ),
            SealApplyOutcome::ReplayedOne
        );
    }
    let edge = guarded
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == joint_id)
        .expect("edge retained")
        .semantics
        .as_ref()
        .expect("materialized");
    assert_s1_equal(edge, &twin);

    // --- Proof-only fallback: S1 preserved, nothing invented. ---
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    let (facts, position) = guarded.admit_shape(&init);
    let mut twin = EdgeSemantics::default();
    let mut twin_sink = Vec::new();
    let origin = EffectOrigin::from(&facts);
    twin.observe_with_effects(&facts, &origin, &mut twin_sink);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            joint_id,
            &failure,
            &mut clean,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::FellBack { replayed: 1 }
    );
    let edge = guarded
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == joint_id)
        .expect("edge retained")
        .semantics
        .as_ref()
        .expect("materialized");
    assert_s1_equal(edge, &twin);
    let observations = guarded.registry.joint_observations(16);
    assert!(
        observations.key_operations.is_empty(),
        "fallback exposes no invented object/key facts"
    );
    assert!(
        !observations.unknown_key_operations.is_empty(),
        "definite S1 still accounts unknown-key"
    );

    // --- Real loss: definite completed history stands. ---
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::FaultChanged,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            joint_id,
            &failure,
            &mut h3,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::Degraded { disposed: 0 }
    );
    assert_eq!(
        (
            guarded.edge_calls(joint_id),
            guarded.edge_started(joint_id),
            guarded.edge_completed(joint_id)
        ),
        (2, 1, 1),
        "real loss preserves definite completed S1 history"
    );
}

/// N9: emitter digest tracking is bounded by the current
/// publication: churning single-object publications (each object
/// pruned before the next arrives) never accumulates tracking for
/// absent rows.
#[test]
fn key_operation_emitter_tracking_bounded_across_object_churn() {
    use crate::key_operation_projection::{
        MetadataBlock, MetadataField, ObjectObservations, ObjectRow, ObsStatus, QueriesBlock,
    };

    fn churned(revision: u64, object: u64) -> ObjectObservations {
        let mut observations = ObjectObservations::unavailable(revision, "bootstrap_unavailable");
        observations.status = ObsStatus::Populated;
        observations.reason = "none";
        let blank = MetadataField {
            status: "absent",
            scalar: None,
            curve: None,
            source: None,
            reason: None,
        };
        let block = MetadataBlock {
            class: blank,
            key_type: blank,
            token: blank,
            value_len: blank,
            modulus_bits: blank,
            ec_params: blank,
            parameter_set: blank,
        };
        observations.objects.push(ObjectRow {
            object,
            session: 7,
            origin: "observed",
            creation: None,
            birth: None,
            lifetime: "destroyed",
            lifetime_reason: None,
            attribution: "valid",
            attribution_reason: None,
            requested: block,
            established: block,
            queries: QueriesBlock {
                class: "not_queried",
                key_type: "not_queried",
                token: "not_queried",
                value_len: "not_queried",
                modulus_bits: "not_queried",
                ec_params: "not_queried",
                parameter_set: "not_queried",
            },
            label: None,
            successful_references: 1,
            successful_key_references: 0,
            accessing_sessions: 1,
            creation_truncated: false,
        });
        observations
    }

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 8 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    let mut peak = 0usize;
    for id in 1..=2_000u64 {
        let observations = churned(id, id);
        emitter
            .emit(&mut writer, &observations, id * 1_000)
            .unwrap();
        peak = peak.max(emitter.tracked());
    }
    assert_eq!(emitter.tracked(), 1, "only the current row stays tracked");
    assert!(peak <= 2, "tracking never accumulates churn: peak {peak}");
}

/// N6: key history pins its object records inline. Under a
/// 1-object cap, retiring the key-used object then admitting a
/// newcomer must REFUSE the newcomer visibly (ObjectCapacity) while
/// the proved row still names the original — never prune the
/// referent and paper over it with a gap entry.
#[test]
fn key_operation_pinned_key_object_refuses_newcomer() {
    use crate::semantics_objects::{ObjectGap, ObjectLimits};

    const OTHER_KEY: u64 = 0xB3B3_B3B3_B3B3_B3B3;
    let mut scene = JointScene::new();
    scene.model = ObjectSemantics::with_limits(ObjectLimits {
        views_per_instance: 1,
        object_records: 1,
        ..ObjectLimits::policy()
    });
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    // Lifetime 1: create, label, key-use (pins the record),
    // destroy (retires it but the proved row still names it).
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
            input0: Some((CREATED_KEY, 1)),
            getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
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
    let id1 = scene.model.project().objects[0].id;
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0),
    );
    // Lifetime 2: the newcomer must refuse, visibly.
    let mut second = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    second.result = Some(OTHER_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &second,
    );
    let projected = scene.model.project();
    assert!(
        projected.gap(ObjectGap::ObjectCapacity) >= 1,
        "the newcomer refuses visibly while the pin holds"
    );
    assert!(
        projected.object(id1).is_some(),
        "the pinned original stays retained"
    );
    assert_eq!(projected.objects.len(), 1);
    let committed = commit(11, &[&staging], &projected, &keyuse);
    assert!(
        committed
            .key_operations
            .iter()
            .any(|row| row.object == id1.as_u64()),
        "the proved row still names its retained referent"
    );
    assert!(
        !committed
            .gaps
            .iter()
            .any(|gap| gap.reason == "pruned_object_referenced"),
        "a retained referent never dangles"
    );
}
