
#[test]
fn key_operation_c2_foreign_namespace_failure_preserves_live_history() {
    let mut own = JointScene::new();
    let receipt = own.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_quantum(
        &mut own,
        &mut staging,
        &mut reducer,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    prepare_call(&mut own, &mut staging, &sign);
    let before = (
        reducer.calls(),
        reducer.started(),
        reducer.completed(),
        reducer.unknown(),
        sink.len(),
    );
    assert!(reducer.has_live_operations());
    let mut foreign = JointScene::new();
    let receipt = foreign.bootstrap();
    let mut foreign_staging = JointStaging::select_joint(Some(&receipt));
    prepare_call(&mut foreign, &mut foreign_staging, &init);
    let failure = foreign
        .seal_with_fault(7, 6)
        .expect_err("the foreign adapter really observes native loss");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let mut finalizer = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut finalizer,
        &foreign.model,
        own.adapter.ledger_mut(),
        &mut reducer,
        &mut keyuse,
        RegistryInstanceId::from_raw(3),
        &mut sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::Ignored);
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(staging.staged_len(), 1);
    assert!(matches!(
        crate::semantics_objects::journal::H3EvidenceSource::take_h3_disposition(&mut finalizer),
        H3DispositionEvidence::Clean {
            staged_max: u64::MAX,
            pending_floor: None
        }
    ));
    assert_eq!(
        (
            reducer.calls(),
            reducer.started(),
            reducer.completed(),
            reducer.unknown(),
            sink.len()
        ),
        before
    );
    assert!(
        reducer.has_live_operations(),
        "foreign loss has no authority over the selected feed"
    );
    let seal = own.seal().expect("the selected namespace still seals");
    assert_eq!(
        staging
            .apply_seal(
                &seal,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(reducer.completed(), 1);
}

#[test]
fn key_operation_c2_foreign_namespace_registry_delivery_keeps_projection() {
    for loss in [false, true] {
        let mut own = GuardedScene::new();
        let receipt = own.scene.bootstrap();
        let key = own.key(1);
        own.registry.install_joint_receipt(key.clone(), receipt);
        let (_, id) = own.register(1);
        let create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
        let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        for shape in [&create, &init] {
            assert_eq!(
                own.drive_joint(&key, id, shape),
                SealApplyOutcome::ReplayedOne
            );
        }
        let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
        let (facts, position) = own.admit_shape(&sign);
        own.observe(&key, position, facts);
        own.registry
            .publish_with_ledger(own.scene.adapter.ledger_mut());
        ingest_call(&mut own.scene, &sign, position);
        let before = own.registry.joint_observations(9);
        let staged = own.scene.adapter.ledger().staged();
        let mut foreign = JointScene::new();
        let receipt = foreign.bootstrap();
        let mut foreign_staging = JointStaging::select_joint(Some(&receipt));
        prepare_call(&mut foreign, &mut foreign_staging, &init);
        let mut finalizer = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
        if loss {
            let failure = foreign
                .seal_with_fault(7, 6)
                .expect_err("genuine foreign loss");
            assert_eq!(
                own.registry.deliver_joint_algorithm_failure_for_test(
                    id,
                    &failure,
                    &mut finalizer,
                    &foreign.model,
                    own.scene.adapter.ledger_mut()
                ),
                FailureApplyOutcome::Ignored
            );
        } else {
            let seal = foreign.seal().expect("foreign call seals");
            assert_eq!(
                own.registry.deliver_joint_algorithm_seal_for_test(
                    id,
                    &seal,
                    &foreign.model,
                    own.scene.adapter.ledger_mut()
                ),
                SealApplyOutcome::Held
            );
        }
        assert_eq!(
            own.registry.joint_observations(9),
            before,
            "foreign delivery cannot replace a retained object projection or S1 history"
        );
        assert_eq!(own.scene.adapter.ledger().staged(), staged);
        assert!(
            matches!(
                crate::semantics_objects::journal::H3EvidenceSource::take_h3_disposition(
                    &mut finalizer
                ),
                H3DispositionEvidence::Clean {
                    staged_max: u64::MAX,
                    pending_floor: None
                }
            ),
            "foreign delivery never takes completeness"
        );
        let seal = own
            .scene
            .seal()
            .expect("own queued terminal remains healthy");
        assert_eq!(
            own.registry.deliver_joint_algorithm_seal_for_test(
                id,
                &seal,
                &own.scene.model,
                own.scene.adapter.ledger_mut()
            ),
            SealApplyOutcome::ReplayedOne
        );
        assert_eq!(own.edge_calls(id), 3);
        let observations = own.registry.joint_observations(10);
        // The proved label-less key rows under `unknown` metadata;
        // either bucket counts the one completed operation exactly once.
        assert_eq!(
            observations
                .unknown_key_operations
                .iter()
                .map(|row| row.completed)
                .sum::<u64>()
                + observations
                    .key_operations
                    .iter()
                    .map(|row| row.completed)
                    .sum::<u64>(),
            1
        );
    }
}

#[test]
fn key_operation_c2_early_loss_scope_comes_from_adapter_not_request() {
    let mut own = JointScene::new();
    let receipt = own.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    prepare_call(&mut own, &mut staging, &init);
    let mut foreign = JointScene::new();
    let foreign_receipt = foreign.bootstrap();
    let mut foreign_staging = JointStaging::select_joint(Some(&foreign_receipt));
    prepare_call(&mut foreign, &mut foreign_staging, &init);
    let audit = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(u64::MAX),
        own.fixture.attachment().generation(),
    );
    let frontier = own.adapter.consumed_frontier();
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&foreign_receipt));
    let failure = own
        .adapter
        .seal(
            &mut own.model,
            &audit,
            &foreign_receipt,
            frontier,
            &mut births,
            &SteadyFaultCell(8),
        )
        .expect_err("real loss precedes the wrong bootstrap check");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        failure.affects_domain(receipt.domain()),
        "an admitted, not-yet-model-registered key is affected"
    );
    assert!(
        !failure.affects_domain(foreign_receipt.domain()),
        "the request cannot retarget an adapter loss"
    );
    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut finalizer = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        foreign_staging
            .apply_algorithm_failure_for_test(
                &failure,
                &mut finalizer,
                &own.model,
                foreign.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(4),
                &mut sink,
                None
            )
            .0,
        FailureApplyOutcome::Ignored
    );
    assert_eq!(foreign_staging.staged_len(), 1);
    assert_eq!(
        staging
            .apply_algorithm_failure_for_test(
                &failure,
                &mut finalizer,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        FailureApplyOutcome::Degraded { disposed: 1 }
    );
    assert_eq!(staging.history_disposed(), 1);
    assert_eq!(
        staging
            .apply_algorithm_failure_for_test(
                &failure,
                &mut finalizer,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        FailureApplyOutcome::Ignored,
        "the same scoped loss disposes once"
    );
}

#[test]
fn key_operation_c2_unknown_request_is_inert_and_own_receipt_refresh_keeps_frontier() {
    let mut own = JointScene::new();
    let receipt = own.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    prepare_call(&mut own, &mut staging, &init);
    let foreign = JointScene::new();
    let foreign_receipt = foreign.bootstrap();
    let audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(u64::MAX),
        own.fixture.attachment().generation(),
    );
    let frontier = own.adapter.consumed_frontier();
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&foreign_receipt));
    let failure = own
        .adapter
        .seal(
            &mut own.model,
            &audit,
            &foreign_receipt,
            frontier,
            &mut births,
            &SteadyFaultCell(7),
        )
        .expect_err("unknown key never selects this adapter's domain");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert!(!failure.affects_domain(receipt.domain()));
    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut finalizer = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        staging
            .apply_algorithm_failure_for_test(
                &failure,
                &mut finalizer,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        FailureApplyOutcome::Ignored
    );
    assert_eq!(staging.staged_len(), 1);
    let refreshed = own.bootstrap();
    assert_eq!(refreshed.domain(), receipt.domain());
    let seal = own
        .seal()
        .expect("same-domain refreshed birth seals existing input");
    assert_eq!(
        staging
            .apply_seal(
                &seal,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        SealApplyOutcome::ReplayedOne
    );
    let count = reducer.calls();
    let refreshed = own.bootstrap();
    assert_eq!(refreshed.domain(), receipt.domain());
    assert_eq!(
        staging
            .apply_seal(
                &seal,
                &own.model,
                own.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None
            )
            .0,
        SealApplyOutcome::Held
    );
    assert_eq!(
        reducer.calls(),
        count,
        "refresh cannot reset consumed identity or replay history"
    );
}

#[test]
fn key_operation_c2_reordered_seal_refuses_then_recovers_in_order() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Two same-shaped Inits (same session): only invocation identity
    // distinguishes them.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (_, first_pos) = prepare_call(&mut scene, &mut staging, &init);
    let first = scene.seal().expect("first quantum seals");
    assert_eq!(first.prefix.settled().len(), 1);
    let (_, second_pos) = prepare_call(&mut scene, &mut staging, &init);
    let second = scene.seal().expect("second quantum seals");
    assert_eq!(second.prefix.settled().len(), 1);
    assert!(first_pos < second_pos, "non-vacuous order");
    assert_eq!(staging.staged_len(), 2);

    // The second seal first: held — its invocation is not the head.
    let (outcome, _) = staging.apply_seal(
        &second,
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
        SealApplyOutcome::Held,
        "a matching shape is not exact call identity"
    );
    assert_eq!(staging.staged_len(), 2, "held seals keep staging");
    assert_eq!(joint.calls(), 0, "held seals reduce nothing");
    // In-order delivery replays each exactly once.
    let (outcome, _) = staging.apply_seal(
        &first,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    let (outcome, _) = staging.apply_seal(
        &second,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    assert_eq!(staging.staged_len(), 0);
    assert_eq!(joint.calls(), 2, "each invocation replays exactly once");
    assert_eq!(staging.reduced(), 2, "the held quantum never replayed");
}

/// C2 remainder (fix round 2): consumption is irreversible — no
/// bounded forget window for live claims. 1,025 same-shaped seals
/// consume (historically evicting the first ticket from the 1,024-slot dedup);
/// reapplying the first seal against a new head still holds: its
/// invocation lies below the staging frontier and can never match
/// again. The selector retains its historical name; frontier now enforces
/// the same permanent refusal without allocating the redundant dedup storage.
#[test]
fn key_operation_c2_consumption_survives_fifo_eviction() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let mut first_seal = None;
    for n in 0..=1024u64 {
        let (_, position) = prepare_call(&mut scene, &mut staging, &init);
        let seal = scene.seal().expect("quantum seals");
        assert_eq!(seal.prefix.settled().len(), 1, "iteration {n}");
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
        assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "iteration {n}");
        if n == 0 {
            assert_eq!(position, first_pos_of(&seal), "seal binds its admission");
            first_seal = Some(seal);
        }
    }
    assert_eq!(staging.reduced(), 1025);
    // One new head, then the first seal again: held forever.
    let (_, _) = prepare_call(&mut scene, &mut staging, &init);
    let first = first_seal.expect("kept the first seal");
    let (outcome, _) = staging.apply_seal(
        &first,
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
        SealApplyOutcome::Held,
        "bounded dedup eviction cannot re-authorize an old seal"
    );
    assert_eq!(staging.reduced(), 1025, "the old seal replays nothing");
}

#[test]
fn key_operation_c2_frontier_disposed_and_resource_refused_heads_never_replay() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SemanticResourcePool};
    for resource_refusal in [false, true] {
        let mut scene = JointScene::new();
        let receipt = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&receipt));
        let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (_, first_position) = prepare_call(&mut scene, &mut staging, &init);
        let first = scene.seal().expect("actual own call seals");
        let pool = SemanticResourcePool::default();
        let mut reducer = EdgeSemantics::with_resources(&pool).unwrap();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        if resource_refusal {
            pool.reference_set_limit(pool.snapshot().charged_bytes);
            assert_eq!(
                staging
                    .apply_seal(
                        &first,
                        &scene.model,
                        scene.adapter.ledger_mut(),
                        &mut reducer,
                        &mut keyuse,
                        RegistryInstanceId::from_raw(3),
                        &mut sink,
                        None,
                    )
                    .0,
                SealApplyOutcome::ResourceRefused
            );
            pool.reference_set_limit(SEMANTIC_RESOURCE_LIMIT);
        } else {
            // The H9 loss/timeout disposal entry point consumes a head as
            // history. No successful semantic replay or H0 report is scripted.
            assert_eq!(
                staging
                    .dispose_below_barrier(Some(first_position), Some(scene.adapter.ledger_mut())),
                1
            );
        }
        assert_eq!(staging.staged_len(), 0);
        assert_eq!(staging.history_disposed(), 1);
        let (_, next_position) = prepare_call(&mut scene, &mut staging, &init);
        assert!(next_position > first_position);
        let before = reducer.calls();
        assert_eq!(
            staging
                .apply_seal(
                    &first,
                    &scene.model,
                    scene.adapter.ledger_mut(),
                    &mut reducer,
                    &mut keyuse,
                    RegistryInstanceId::from_raw(3),
                    &mut sink,
                    None,
                )
                .0,
            SealApplyOutcome::Held
        );
        assert_eq!(staging.staged_len(), 1);
        assert_eq!(reducer.calls(), before);
        let next = scene.seal().expect("new own invocation seals");
        assert_eq!(
            staging
                .apply_seal(
                    &next,
                    &scene.model,
                    scene.adapter.ledger_mut(),
                    &mut reducer,
                    &mut keyuse,
                    RegistryInstanceId::from_raw(3),
                    &mut sink,
                    None,
                )
                .0,
            SealApplyOutcome::ReplayedOne
        );
    }
}

#[test]
fn key_operation_c2_frontier_new_session_reuses_positions_with_foreign_seals_inert() {
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let mut old = JointScene::new();
    let receipt = old.bootstrap();
    let mut old_staging = JointStaging::select_joint(Some(&receipt));
    let (_, old_position) = prepare_call(&mut old, &mut old_staging, &init);
    let old_seal = old.seal().expect("old namespace seals its own input");
    let mut old_reducer = EdgeSemantics::default();
    let mut old_keyuse = KeyUseReducer::new();
    let mut old_sink = Vec::new();
    assert_eq!(
        old_staging
            .apply_seal(
                &old_seal,
                &old.model,
                old.adapter.ledger_mut(),
                &mut old_reducer,
                &mut old_keyuse,
                RegistryInstanceId::from_raw(3),
                &mut old_sink,
                None,
            )
            .0,
        SealApplyOutcome::ReplayedOne
    );

    let mut new = JointScene::new();
    let receipt = new.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let (_, position) = prepare_call(&mut new, &mut staging, &init);
    assert_eq!(old_position, position);
    let own = new.seal().expect("new namespace seals its own input");
    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    assert_eq!(
        staging
            .apply_seal(
                &old_seal,
                &old.model,
                new.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None,
            )
            .0,
        SealApplyOutcome::Held
    );
    assert_eq!(staging.staged_len(), 1);
    assert_eq!(reducer.calls(), 0);
    assert_eq!(
        staging
            .apply_seal(
                &own,
                &new.model,
                new.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None,
            )
            .0,
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        staging
            .apply_seal(
                &old_seal,
                &old.model,
                new.adapter.ledger_mut(),
                &mut reducer,
                &mut keyuse,
                RegistryInstanceId::from_raw(3),
                &mut sink,
                None,
            )
            .0,
        SealApplyOutcome::Held
    );
    assert_eq!(staging.reduced(), 1);
    // This uses the established H8/H9 algorithm scenes. It does not claim
    // actual native cleanup or capture-owned A→B Session transfer acceptance.
}

#[test]
fn key_operation_c2_frontier_max_disposal_cannot_wrap_or_reset() {
    let mut scene = JointScene::new();
    let receipt = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let facts = SemanticCall {
        function: "C_Sign".into(),
        ..SemanticCall::default()
    };
    staging
        .stage(
            facts.clone(),
            EffectOrigin::from(&facts),
            u64::MAX,
            scene.adapter.ledger_mut(),
        )
        .unwrap();
    assert_eq!(
        staging.dispose_below_barrier(None, Some(scene.adapter.ledger_mut())),
        1
    );
    for position in [0, 1, u64::MAX - 1, u64::MAX] {
        assert_eq!(
            staging.stage(
                facts.clone(),
                EffectOrigin::from(&facts),
                position,
                scene.adapter.ledger_mut()
            ),
            Err(StagingRefusal::ReplayRefused)
        );
    }
    assert_eq!(staging.history_disposed(), 1);
    assert_eq!(staging.reduced(), 0);
    assert_eq!(staging.staged_len(), 0);
}

/// The admission ordinal one single-call seal binds (C2 test helper):
/// the settled call's key.
fn first_pos_of(seal: &SealSuccess) -> u64 {
    seal.prefix.settled()[0].key.admission()
}

/// G29 (N1b): cross-session destroy through Joint. A live use from
/// session 7 destroyed from session 8 loses its join (session never
/// gates retirement); a completed use's definite history stands
/// while the object row shows destroyed. S1 records the destroy
/// without inventing an operation.
#[test]
fn key_operation_n1c_shared_owner_unsettled_census() {
    // N1(c): H8 open begins, staged H9 payloads, model pending calls
    // and prospective key associations share ONE reservation owner:
    // 4,092 opens + 1 staged + 3 assocs fill the 4,096 census, and
    // the next charge in ANY population refuses even though no
    // per-population cap is reached.
    let mut scene = JointScene::new();
    let create = function_id("C_CreateObject");
    for sequence in 1..=4_092u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    assert_eq!(scene.adapter.ledger().census(), 4_092);
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let call = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let admitted = scene.fixture.admit_shaped(
        call.session.unwrap_or(SESSION),
        call.name,
        call.rv,
        call.mechanism,
        call.capture,
        call.flags,
    );
    scene.adapter.attest_key(&admitted).expect("call attests");
    let facts = admitted.s1_facts().clone();
    let origin = EffectOrigin::from(&facts);
    let position = admitted.h0_ordinal();
    staging
        .stage(facts, origin, position, scene.adapter.ledger_mut())
        .expect("stages at census 4,092");
    assert_eq!(scene.adapter.ledger().census(), 4_093);
    // Three prospective associations against the same owner: one
    // S1Only-direct start fanned over distinct instances.
    let mut edge = EdgeSemantics::default();
    let mut start_sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    let start_origin = EffectOrigin::from(&c);
    edge.observe_with_effects(&c, &start_origin, &mut start_sink);
    let start = start_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    let mut keyuse = KeyUseReducer::new();
    for n in 0..3u32 {
        keyuse.observe_effect_from_stage(
            RegistryInstanceId::from_raw(n),
            &start,
            Some(scene.adapter.ledger_mut()),
            None,
            None,
        );
    }
    assert_eq!(keyuse.open().len(), 3);
    assert_eq!(scene.adapter.ledger().census(), 4_096);
    // The next charge in every population refuses: the shared
    // ceiling binds, not the per-population caps.
    assert_eq!(
        scene.ingest(&begin_bytes(1, 4_093, create, 0)),
        JournalDisposition::BeginRefusedCapacity
    );
    let call2 = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let admitted2 = scene.fixture.admit_shaped(
        call2.session.unwrap_or(SESSION),
        call2.name,
        call2.rv,
        call2.mechanism,
        call2.capture,
        call2.flags,
    );
    scene.adapter.attest_key(&admitted2).expect("call attests");
    let facts2 = admitted2.s1_facts().clone();
    let origin2 = EffectOrigin::from(&facts2);
    assert_eq!(
        staging.stage(
            facts2,
            origin2,
            admitted2.h0_ordinal(),
            scene.adapter.ledger_mut()
        ),
        Err(StagingRefusal::Full)
    );
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(3),
        &start,
        Some(scene.adapter.ledger_mut()),
        None,
        None,
    );
    assert_eq!(keyuse.open().len(), 3, "fourth assoc refuses");
    assert_eq!(keyuse.refused_opens().len(), 1);
    let domain = crate::semantics_objects::ObjectDomain::reference(9, 9, 9, 9, 1);
    scene
        .model
        .register_domain(domain)
        .expect("reference domain registers");
    let model_origin = crate::semantics_objects::OriginFact {
        domain,
        cut: crate::semantics_objects::RefCut::reference(1),
        key: crate::semantics_objects::CallKey::reference(1),
        entry_ns: 100,
        function: crate::kinds::function_id("C_CreateObject").expect("known function"),
        session: crate::semantics_objects::HandleInput::Absent,
        inputs: [
            crate::semantics_objects::HandleInput::Absent,
            crate::semantics_objects::HandleInput::Absent,
        ],
        requested: [None, None],
        entry_mechanism: crate::semantics_objects::MechanismEvidence::NotCaptured,
        scope: crate::semantics_objects::SlotScope::Unknown,
        entry_output: crate::semantics_objects::OutputEvidence::NotCaptured,
        thread: 1,
    };
    assert_eq!(
        scene.model.begin(model_origin, scene.adapter.ledger_mut()),
        Err(crate::semantics_objects::ObjectGap::PendingCapacity)
    );
}
