
/// N14: Joint seal replay reserves H3 resources: the shared charge
/// grows when the replay adds machine/mechanism/provenance state.
#[test]
fn key_operation_n14_joint_replay_reserves_resources() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Grounding quanta (create + label) first, like every proved flow.
    let create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    for shape in [&create, &get] {
        assert_eq!(
            guarded.drive_joint(&joint_key, joint_id, shape),
            SealApplyOutcome::ReplayedOne
        );
    }
    // The Init replay adds a live machine plus mechanism/provenance
    // rows: the shared H3 charge must grow.
    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    ingest_call(&mut guarded.scene, &shape, position);
    let seal = guarded.scene.seal().expect("init quantum seals");
    let before = guarded.registry.semantic_resource_snapshot().charged_bytes;
    let outcome = guarded.registry.deliver_joint_algorithm_seal_for_test(
        joint_id,
        &seal,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    let after = guarded.registry.semantic_resource_snapshot().charged_bytes;
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    eprintln!("Joint Init replay charge: {before} -> {after}");
    assert!(
        after > before,
        "a new machine/mechanism/provenance must reserve its H3 charge"
    );
}

/// N14: small-budget N/N+1 refusal with a useful sibling and eligible
/// release. A fits; B's identical replay refuses (claim consumed,
/// head disposed as history, feed stays Joint); A's live machine
/// stays useful and completes; its release makes room for B's retry.
#[test]
fn key_operation_n14_small_budget_refuses_n_plus_one() {
    use crate::semantics_edge::resources::{REDUCER_BASE_CHARGE, SEMANTIC_TRANSITION_SCRATCH};

    // The consumed receipt leaves its grant table allocated and charged.
    // Measure that retained prepayment separately from one Init's growth.
    let (registration_prepay, growth) = {
        let mut probe = GuardedScene::new();
        let baseline = probe.registry.semantic_resource_snapshot().charged_bytes;
        let bootstrap = probe.scene.bootstrap();
        let key = probe.key(1);
        assert!(probe.registry.install_joint_receipt(key.clone(), bootstrap));
        let (_, id) = probe.register(1);
        let prepay = probe.registry.semantic_resource_snapshot().charged_bytes - baseline;
        assert!(prepay > 0, "the consumed grant retains its paid table");
        let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (facts, position) = probe.admit_shape(&shape);
        probe.observe(&key, position, facts);
        probe
            .registry
            .publish_with_ledger(probe.scene.adapter.ledger_mut());
        ingest_call(&mut probe.scene, &shape, position);
        let seal = probe.scene.seal().expect("probe quantum seals");
        let before = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert_eq!(
            probe.registry.deliver_joint_algorithm_seal_for_test(
                id,
                &seal,
                &probe.scene.model,
                probe.scene.adapter.ledger_mut()
            ),
            SealApplyOutcome::ReplayedOne
        );
        let after = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert!(after > before, "probe: replay reserves");
        (prepay, after - before)
    };
    eprintln!("calibrated Init growth: {growth}");

    let mut guarded = GuardedScene::new();
    // Room for the retained grant table, both reducers, A's full Init and
    // all but 100 bytes of B's. A's net release makes room for B's retry.
    guarded.registry.reference_semantic_resource_limit(
        SEMANTIC_TRANSITION_SCRATCH + registration_prepay + 2 * REDUCER_BASE_CHARGE + 2 * growth
            - 100,
    );
    let bootstrap = guarded.scene.bootstrap();
    let a_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(a_key.clone(), bootstrap);
    let (_, a_id) = guarded.register(1);
    let bootstrap = guarded.scene.bootstrap();
    let b_key = guarded.key(2);
    guarded
        .registry
        .install_joint_receipt(b_key.clone(), bootstrap);
    let (_, b_id) = guarded.register(2);
    assert_eq!(
        guarded.registry.semantic_resource_snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + registration_prepay,
        "both consumed grants reuse one retained allocation, before either reducer exists"
    );

    // A fits.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    assert_eq!(
        guarded.drive_joint(&a_key, a_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    // B's identical replay refuses: same shape, no room.
    assert_eq!(
        guarded.drive_joint(&b_key, b_id, &init),
        SealApplyOutcome::ResourceRefused
    );
    assert_eq!(
        guarded.registry.semantic_resource_snapshot().refused,
        1,
        "the pool counts the refusal"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(b_id),
        Some(FeedMode::Joint),
        "refusal keeps the feed Joint"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "the refused head releases its ticket"
    );
    // A's live machine stays useful (refusal is instance-local).
    let before_completion = guarded.registry.semantic_resource_snapshot().charged_bytes;
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&a_key, a_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    assert!(
        guarded.registry.semantic_resource_snapshot().charged_bytes < before_completion,
        "completing A releases live machine storage"
    );
    // Eligible release made room: B's retry fits.
    assert_eq!(
        guarded.drive_joint(&b_key, b_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    let pool = guarded.registry.semantic_resource_snapshot();
    let reserve = guarded.registry.semantic_storage_reserver();
    assert_semantic_pool_refunded_after_drop(guarded, reserve, pool.limit_bytes);
}

/// N14: fallback replay reserves too, and mid-fallback refusal
/// preserves invalidation: the first call replays, the second
/// refuses, live S1 ends Unknown with terminals teed (no leaked
/// opens), the rest disposes as history.
#[test]
fn key_operation_n14_fallback_replay_reserves_and_disposes_on_refusal() {
    use crate::semantics_edge::resources::{REDUCER_BASE_CHARGE, SEMANTIC_TRANSITION_SCRATCH};

    // --- Default pool: fallback replay reserves. ---
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    let init7 = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let mut init8 = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init8.session = Some(8);
    for shape in [&init7, &init8] {
        let (facts, position) = guarded.admit_shape(shape);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    }
    assert_eq!(guarded.scene.adapter.ledger().staged(), 2);
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let before = guarded.registry.semantic_resource_snapshot().charged_bytes;
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut clean,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    let after = guarded.registry.semantic_resource_snapshot().charged_bytes;
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 2 });
    eprintln!("fallback replay charge: {before} -> {after}");
    assert!(after > before, "fallback replay must reserve its H3 charge");

    // --- Small budget: the second replay refuses; live S1 ends
    // Unknown with terminals teed, the rest disposes as history. ---
    let (registration_prepay, growth) = {
        let mut probe = GuardedScene::new();
        let baseline = probe.registry.semantic_resource_snapshot().charged_bytes;
        let bootstrap = probe.scene.bootstrap();
        let key = probe.key(1);
        assert!(probe.registry.install_joint_receipt(key.clone(), bootstrap));
        let (_, id) = probe.register(1);
        let prepay = probe.registry.semantic_resource_snapshot().charged_bytes - baseline;
        assert!(prepay > 0, "the consumed grant retains its paid table");
        let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (facts, position) = probe.admit_shape(&shape);
        probe.observe(&key, position, facts);
        probe
            .registry
            .publish_with_ledger(probe.scene.adapter.ledger_mut());
        ingest_call(&mut probe.scene, &shape, position);
        let seal = probe.scene.seal().expect("probe quantum seals");
        let before = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert_eq!(
            probe.registry.deliver_joint_algorithm_seal_for_test(
                id,
                &seal,
                &probe.scene.model,
                probe.scene.adapter.ledger_mut()
            ),
            SealApplyOutcome::ReplayedOne
        );
        let after = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert!(after > before, "probe: replay reserves");
        (prepay, after - before)
    };
    let mut guarded = GuardedScene::new();
    // Keep the grant table paid, then allow one Init plus 512 bytes of
    // the second machine-only growth (1024): replay two must refuse.
    guarded.registry.reference_semantic_resource_limit(
        SEMANTIC_TRANSITION_SCRATCH + registration_prepay + REDUCER_BASE_CHARGE + growth + 512,
    );
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    assert_eq!(
        guarded.registry.semantic_resource_snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + registration_prepay,
        "registration retains only the calibrated grant table"
    );
    for shape in [&init7, &init8] {
        let (facts, position) = guarded.admit_shape(shape);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    }
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut clean,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 1 });
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "refusal disposes the rest as history"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "fallback still degrades the feed"
    );
    // Live S1 ended Unknown with terminals teed: no leaked opens.
    let observations = guarded.registry.joint_observations(9);
    let row = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("the replayed start's terminal routes to unknown-key");
    assert_eq!((row.unknown, row.active), (1, 0));
    assert_eq!(guarded.registry.semantic_resource_snapshot().refused, 1);
    assert_eq!(guarded.scene.adapter.ledger().charged_bytes(), 0);
    let pool = guarded.registry.semantic_resource_snapshot();
    let reserve = guarded.registry.semantic_storage_reserver();
    assert_semantic_pool_refunded_after_drop(guarded, reserve, pool.limit_bytes);
}

/// Keep a handle to the original pool after all its owners are gone. Filling
/// exactly the non-scratch headroom detects both leaked and over-refunded leases.
fn assert_semantic_pool_refunded_after_drop(
    owner: impl Sized,
    reserve: crate::semantics_edge::resources::SemanticResourceReserver,
    limit: usize,
) {
    use crate::semantics_edge::resources::SEMANTIC_TRANSITION_SCRATCH;

    drop(owner);
    let repaid = reserve
        .reserve(limit - SEMANTIC_TRANSITION_SCRATCH)
        .expect("every persistent lease returns its exact charge on owner drop");
    assert!(
        reserve.reserve(1).is_err(),
        "the permanently reserved scratch was not over-refunded"
    );
    drop(repaid);
}

#[test]
fn key_operation_n1_ledger_contact_releases_before_new_staging() {
    use crate::semantics_objects::journal::MAX_UNSETTLED_STAGED;
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    assert_eq!(
        g.drive_joint(&key, id, &init),
        SealApplyOutcome::ReplayedOne
    );
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    g.drive_s1only(&key, &sign);
    assert!(g.registry.keyuse_for_test().open().is_empty());
    assert_eq!(
        g.scene.adapter.ledger().census(),
        1,
        "the ended shared ticket awaits contact"
    );
    for token in 0..MAX_UNSETTLED_STAGED - 1 {
        g.scene
            .adapter
            .ledger_mut()
            .charge_model(10_000 + token as u64, 1)
            .unwrap();
    }
    let (facts, pos) = g.admit_shape(&init);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(
        g.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "an already-ended association cannot force a false capacity fallback"
    );
    assert_eq!(g.scene.adapter.ledger().staged(), 1);
    assert_eq!(g.scene.adapter.ledger().census(), MAX_UNSETTLED_STAGED);
}

/// Sustained 10k/s with ~300 ms seal delay holds ~3,080 unsettled
/// BEGINs (Little's law); the staging table must absorb them so quanta
/// fill instead of closing early (early closes fragment flow into small
/// quanta whose per-quantum waits overload the single-flight machine).
#[test]
fn key_operation_staging_holds_sustained_10k_backlog() {
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    assert_eq!(
        g.drive_joint(&key, id, &init),
        SealApplyOutcome::ReplayedOne
    );
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    g.drive_s1only(&key, &sign);
    assert_eq!(
        g.scene.adapter.ledger().census(),
        1,
        "the ended shared ticket awaits contact"
    );
    for token in 0..3_100 {
        g.scene
            .adapter
            .ledger_mut()
            .charge_model(20_000 + token as u64, 1)
            .unwrap();
    }
    assert_eq!(
        g.scene.adapter.ledger().census(),
        3_101,
        "one ended ticket plus a 3,100-call sustained backlog fits"
    );
}

#[test]
fn key_operation_n1_empty_ledger_publish_releases_ended_association() {
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    assert_eq!(
        g.drive_joint(&key, id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(g.scene.adapter.ledger().census(), 1);
    // Without a ledger, a proof fallback followed by Sign ends the
    // shared association and defers its release until ledger contact.
    let update = ShapedS1::shaped("C_SignUpdate", CkRv::OK.0, 0, op_capture());
    let (facts, pos) = g.admit_shape(&update);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    g.drive_s1only(&key, &sign);
    assert!(g.registry.keyuse_for_test().open().is_empty());
    assert_eq!(
        g.scene.adapter.ledger().census(),
        2,
        "staging and association releases pend"
    );
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(
        g.scene.adapter.ledger().census(),
        0,
        "an empty ledger-bearing publish must release all eligible tickets"
    );
    assert_eq!(g.scene.adapter.ledger().charged_bytes(), 0);
}

/// Ordered fallback precedes all seal/failure delivery: accounting must
/// survive independently of the still-missing object publication proof.
fn first_fallback_accounting(capacity: bool, invalidate: bool, retire: bool) {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Retirement, Scope, loss, position, retirement,
    };
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let (sibling, sibling_id) = g.register(2);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let update = ShapedS1::shaped("C_SignUpdate", CkRv::OK.0, 0, op_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    g.drive_s1only(&sibling, &init);
    let (facts, pos) = g.admit_shape(&init);
    g.observe(&key, pos, facts);
    let init_position = pos;
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.scene.adapter.ledger().staged(), 1);
    if capacity {
        let limit = g.scene.adapter.ledger().charged_bytes();
        g.scene.adapter.ledger_mut().set_byte_limit(limit);
    }
    let (facts, pos) = g.admit_shape(&update);
    g.observe(&key, pos, facts);
    if capacity {
        g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
        g.scene.adapter.ledger_mut().set_byte_limit(u64::MAX);
    } else {
        g.registry.publish();
    }
    assert_eq!(g.registry.joint_feeds(), 0);
    assert_eq!(g.registry.feed_mode_for_test(id), Some(FeedMode::S1Only));
    assert_eq!(g.registry.keyuse_for_test().open().len(), 2);
    assert_eq!(
        g.registry.joint_observations(1).reason,
        "proof_refused_fallback"
    );
    if invalidate {
        let barrier = g.scene.fixture.admit_function("C_Sign").h0_ordinal();
        if retire {
            g.registry.retire_instance(retirement(
                Retirement::Exact(key.clone()),
                position(g.domain, barrier),
                InstanceReason::InstanceRetired,
            ));
        } else {
            g.registry.note_instance_semantic_loss(loss(
                Scope::Exact(key.clone()),
                position(g.domain, barrier),
                InstanceReason::SemanticLoss,
            ));
        }
        g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
        // The healthy sibling still owns its open.
        assert_eq!(g.registry.keyuse_for_test().open().len(), 1);
    } else {
        let (facts, pos) = g.admit_shape(&sign);
        g.observe(&key, pos, facts);
        g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
        assert_eq!(g.edge_completed(id), 1);
        assert_eq!(
            g.registry.keyuse_for_test().open().len(),
            1,
            "the ordinary terminal closes the fallback open"
        );
    }
    g.drive_s1only(&sibling, &sign);
    assert_eq!(g.edge_completed(sibling_id), 1);
    // A repeated pair (or a new sibling after retirement) still accounts once.
    let repeat_key = if retire { g.register(3).0 } else { key.clone() };
    g.drive_s1only(&repeat_key, &init);
    g.drive_s1only(&repeat_key, &sign);
    assert_eq!(g.registry.keyuse_for_test().open().len(), 0);
    assert!(g.registry.keyuse_for_test().refused_opens().is_empty());
    let counters = g.registry.keyuse_for_test().unknown_counters();
    assert_eq!(
        counters.iter().map(|r| r.completed).sum::<u64>(),
        if invalidate { 2 } else { 3 }
    );
    assert_eq!(
        counters.iter().map(|r| r.unknown).sum::<u64>(),
        u64::from(invalidate)
    );
    assert_eq!(counters.iter().map(|r| r.active).sum::<u64>(), 0);
    assert!(
        g.registry.keyuse_for_test().aggregates().is_empty(),
        "no object authority invented"
    );
    assert_eq!(
        g.registry.joint_observations(2).reason,
        "proof_refused_fallback"
    );
    assert_eq!(
        g.scene.adapter.ledger().census(),
        0,
        "eligible shared charges returned"
    );
    if !invalidate {
        ingest_call(&mut g.scene, &init, init_position);
        let seal = g.scene.seal().expect("the delayed original Init seals");
        assert_eq!(
            g.registry.deliver_joint_algorithm_seal_for_test(
                id,
                &seal,
                &g.scene.model,
                g.scene.adapter.ledger_mut()
            ),
            SealApplyOutcome::Held
        );
        assert!(g.registry.keyuse_for_test().open().is_empty());
        assert_eq!(
            g.registry.joint_observations(3).reason,
            "proof_refused_fallback",
            "inert late delivery creates no object authority"
        );
    }
}

#[test]
fn key_operation_n15_first_unsealable_fallback_keeps_accounting() {
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, pos) = g.admit_shape(&init);
    g.observe(&key, pos, facts.clone());
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    // S1's synthetic async completion is outside H8's sealable table.
    // It cannot overtake the queued Init and it cannot end that Init.
    let minted = g.scene.fixture.admit_function("C_SignInit");
    g.observe(
        &key,
        minted.h0_ordinal(),
        SemanticCall {
            function: "C_AsyncComplete".into(),
            session: facts.session,
            target_function: crate::kinds::function_id("C_Sign").unwrap(),
            capture: op_capture(),
            ts_ns: facts.ts_ns + 100,
            authorized: true,
            unambiguous: true,
            attributable: true,
            ..SemanticCall::default()
        },
    );
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.registry.joint_feeds(), 0);
    assert_eq!(g.registry.keyuse_for_test().open().len(), 1);
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, pos) = g.admit_shape(&sign);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.edge_completed(id), 1);
    assert!(g.registry.keyuse_for_test().open().is_empty());
    assert_eq!(
        g.scene.adapter.ledger().census(),
        0,
        "the eligible association charge returns"
    );
    assert_eq!(
        g.registry.joint_observations(1).reason,
        "proof_refused_fallback"
    );
}

#[test]
fn key_operation_n15_first_capacity_fallback_keeps_accounting() {
    first_fallback_accounting(true, false, false);
}

#[test]
fn key_operation_n15_first_missing_ledger_fallback_keeps_accounting() {
    first_fallback_accounting(false, false, false);
}

#[test]
fn key_operation_n15_first_fallback_loss_keeps_accounting() {
    first_fallback_accounting(false, true, false);
}

#[test]
fn key_operation_n15_first_fallback_retirement_keeps_accounting() {
    first_fallback_accounting(false, true, true);
}

/// N15: capture-wide effect accounting continues after the final
/// Joint-feed exit. Fallback replays A's Init (open) while B's S1Only
/// Init tees alongside; after the transition both terminals plus a
/// repeated fresh pair still account (completed, none stuck).
#[test]
fn key_operation_n15_post_fallback_terminals_still_accounted() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let a_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(a_key.clone(), bootstrap);
    let (_, a_id) = guarded.register(1);
    let (b_key, _) = guarded.register(2);

    // B's S1Only Init tees while Joint exists (open).
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    guarded.drive_s1only(&b_key, &init);
    // A's Init stages, then fallback replays it (open).
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&a_key, position, facts);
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
            a_id,
            &failure,
            &mut clean,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::FellBack { replayed: 1 }
    );
    assert_eq!(
        guarded.registry.joint_feeds(),
        0,
        "the final feed fell back"
    );

    // After the transition: both terminals plus a repeated fresh pair.
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    guarded.drive_s1only(&a_key, &sign);
    guarded.drive_s1only(&b_key, &sign);
    guarded.drive_s1only(&a_key, &init);
    guarded.drive_s1only(&a_key, &sign);

    let observations = guarded.registry.joint_observations(11);
    let row = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("S1 accounting continues after the transition");
    assert_eq!((row.completed, row.active), (3, 0));
}

/// N15: the same accounting continues after a real-loss transition:
/// fresh S1Only calls reduce definite outcomes into the retained
/// capture (no object authority invented).
#[test]
fn key_operation_n15_post_loss_s1_still_accounted() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let a_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(a_key.clone(), bootstrap);
    let (_, a_id) = guarded.register(1);

    // One staged call, then real loss disposes it.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&a_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::FaultChanged,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            a_id,
            &failure,
            &mut h3,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::Degraded { disposed: 1 }
    );
    assert_eq!(guarded.registry.joint_feeds(), 0, "the final feed degraded");

    // A fresh S1Only pair after the loss still accounts.
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    guarded.drive_s1only(&a_key, &init);
    guarded.drive_s1only(&a_key, &sign);
    let observations = guarded.registry.joint_observations(12);
    let row = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("S1 accounting continues after the loss");
    assert_eq!((row.completed, row.active), (1, 0));
}

/// C4: capacity fallback preserves original order. The staged Init
/// plus the capacity-refused Sign replay in order (one completed
/// Sign, nothing live) — never the direct terminal overtaking the
/// queued Init. The late Init seal then holds: no double-replay.
/// S1 matches the direct twin exactly.
#[test]
fn key_operation_c4_full_fallback_preserves_order() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Stage the Init, then freeze the pool: the terminal refuses.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (init_facts, init_pos) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, init_pos, init_facts.clone());
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    guarded.scene.adapter.ledger_mut().set_byte_limit(0);
    let (sign_facts, sign_pos) = guarded.admit_shape(&sign);
    guarded.observe(&joint_key, sign_pos, sign_facts.clone());
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    // The late Init seal must not re-replay the fallback. Unfreeze
    // first: the byte pool is shared (N1c), so the freeze that forced
    // staging refusal would also refuse the late begin.
    guarded.scene.adapter.ledger_mut().set_byte_limit(u64::MAX);
    ingest_call(&mut guarded.scene, &init, init_pos);
    let seal = guarded.scene.seal().expect("init quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
        "the late seal never re-replays"
    );
    {
        let edge = guarded
            .registry
            .instance_semantic_edges()
            .find(|record| record.id == joint_id)
            .expect("edge retained")
            .semantics
            .as_ref()
            .expect("materialized");
        assert_eq!(
            (edge.calls(), edge.started(), edge.completed()),
            (2, 1, 1),
            "one completed Sign in original order"
        );
        assert!(!edge.has_live_operations(), "nothing left live");
        let mut twin = EdgeSemantics::default();
        let mut twin_sink = Vec::new();
        for facts in [&init_facts, &sign_facts] {
            let origin = EffectOrigin::from(facts);
            twin.observe_with_effects(facts, &origin, &mut twin_sink);
        }
        assert_s1_equal(edge, &twin);
    }
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "fallback releases tickets"
    );
}
