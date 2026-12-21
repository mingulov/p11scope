
/// A resource-backed legacy head keeps staged custody through replay: its
/// staged charge holds a real lease, so the byte limit still sees it while
/// the replayed open mints its association as a separate reservation
/// (source `None`, zero credit). At staged + assoc − 1 the mint refuses —
/// the open lands refused while S1 still replays the head. Releasing the
/// staged charge before replay would free the allowance and let the mint
/// succeed, refunding a live reservation early.
#[test]
fn key_operation_resource_backed_legacy_replay_holds_staged_custody() {
    use crate::semantics_edge::resources::SemanticResourcePool;

    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let receipt = scene.bootstrap();
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let admitted = admit_call_input(&mut scene, &init);
    scene.adapter.attest_key(&admitted).expect("call attests");
    let facts = admitted.s1_facts().clone();
    let origin = EffectOrigin::from(&facts);
    let position = admitted.h0_ordinal();

    // Calibrate the replayed association bytes on a scratch reserver-less
    // ledger at full limit: the scratch mint always succeeds, so the
    // leftover charge is exactly one association.
    let assoc = {
        let mut scratch = StagingLedger::new();
        let mut staging = JointStaging::select_joint(Some(&receipt));
        staging
            .stage(facts.clone(), origin.clone(), position, &mut scratch)
            .expect("scratch stages");
        let mut reducer = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        let (replayed, _) = staging.ordered_fallback(
            &mut reducer,
            &mut keyuse,
            instance,
            &mut sink,
            Some(&mut scratch),
            None,
        );
        assert_eq!(replayed, 1, "scratch replays the head");
        assert_eq!(
            keyuse.open().len(),
            1,
            "scratch mint succeeds at full limit"
        );
        scratch.charged_bytes()
    };
    assert!(assoc > 0, "the replayed association charges bytes");

    // The same legacy payload (no collection provenance) on a
    // resource-backed ledger: its staged charge holds a real lease.
    let pool = SemanticResourcePool::default();
    let mut ledger = StagingLedger::with_resources(pool.reserver());
    let mut staging = JointStaging::select_joint(Some(&receipt));
    staging
        .stage(facts.clone(), origin.clone(), position, &mut ledger)
        .expect("resource-backed head stages");
    let staged = ledger.charged_bytes();
    assert!(staged > 0, "the staged head charges bytes");
    ledger.set_byte_limit(staged + assoc - 1);

    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let (replayed, _) = staging.ordered_fallback(
        &mut reducer,
        &mut keyuse,
        instance,
        &mut sink,
        Some(&mut ledger),
        None,
    );
    assert_eq!(replayed, 1, "the head still replays through S1");
    assert_eq!(reducer.started(), 1, "S1 owns the replayed start");
    assert!(
        keyuse.open().is_empty(),
        "custody held: staged + assoc exceeds the limit, so the replayed mint refuses"
    );
    assert_eq!(
        keyuse.refused_opens().len(),
        1,
        "the refused open stays tracked for its terminal"
    );
}

/// C4: staging N/N+1 falls back in order. 1,024 Creates stage; the
/// 1,025th refuses Full, replaying all 1,024 in order before its own
/// direct reduction. S1 matches the direct twin exactly.
#[test]
fn key_operation_c4_staging_n_plus_one_falls_back_in_order() {
    use crate::semantics_key_use::JOINT_STAGING_CAPACITY;

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    let create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    let mut twin = EdgeSemantics::default();
    let mut twin_sink = Vec::new();
    for _ in 0..JOINT_STAGING_CAPACITY {
        let (facts, position) = guarded.admit_shape(&create);
        let origin = EffectOrigin::from(&facts);
        twin.observe_with_effects(&facts, &origin, &mut twin_sink);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    }
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        JOINT_STAGING_CAPACITY,
        "N stage"
    );
    // N+1 refuses Full: ordered fallback replays N in order, then N+1
    // reduces direct.
    let (facts, position) = guarded.admit_shape(&create);
    let origin = EffectOrigin::from(&facts);
    twin.observe_with_effects(&facts, &origin, &mut twin_sink);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "capacity fallback degrades the feed"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "fallback releases tickets"
    );
    let edge = guarded
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == joint_id)
        .expect("edge retained")
        .semantics
        .as_ref()
        .expect("materialized");
    assert_eq!(
        edge.calls(),
        JOINT_STAGING_CAPACITY as u64 + 1,
        "every call reduced exactly once"
    );
    assert_s1_equal(edge, &twin);
}

/// C4: missing-ledger fallback preserves order with pended releases.
/// The staged Init plus the ledger-less Sign replay in order (one
/// completed Sign); the ticket releases pend until the next ledger
/// contact, when a seal delivery flushes them. S1 matches the twin.
#[test]
fn key_operation_c4_missing_ledger_falls_back_in_order() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (init_facts, init_pos) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, init_pos, init_facts.clone());
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    // No ledger: the Sign cannot stage, but must not overtake.
    let (sign_facts, sign_pos) = guarded.admit_shape(&sign);
    guarded.observe(&joint_key, sign_pos, sign_facts.clone());
    guarded.registry.publish();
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
        let mut twin = EdgeSemantics::default();
        let mut twin_sink = Vec::new();
        for facts in [&init_facts, &sign_facts] {
            let origin = EffectOrigin::from(facts);
            twin.observe_with_effects(facts, &origin, &mut twin_sink);
        }
        assert_s1_equal(edge, &twin);
    }
    // The ticket release pended (no ledger supplied); the next ledger
    // contact — here a late seal delivery — flushes it.
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "ledger-less releases pend, never leak silently"
    );
    let before = guarded.registry.joint_observations(7);
    let mut foreign = JointScene::new();
    let foreign_receipt = foreign.bootstrap();
    let mut foreign_staging = JointStaging::select_joint(Some(&foreign_receipt));
    prepare_call(&mut foreign, &mut foreign_staging, &init);
    let foreign_seal = foreign
        .seal()
        .expect("foreign namespace seals its own input");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &foreign_seal,
            &foreign.model,
            guarded.scene.adapter.ledger_mut()
        ),
        SealApplyOutcome::Held
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "foreign success cannot release owned deferred charges"
    );
    let failure = foreign
        .seal_with_fault(7, 8)
        .expect_err("foreign loss is adapter-minted");
    let mut finalizer = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            joint_id,
            &failure,
            &mut finalizer,
            &foreign.model,
            guarded.scene.adapter.ledger_mut()
        ),
        FailureApplyOutcome::Ignored
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "foreign failure cannot release owned deferred charges"
    );
    assert_eq!(guarded.registry.joint_observations(7), before);
    assert!(matches!(
        crate::semantics_objects::journal::H3EvidenceSource::take_h3_disposition(&mut finalizer),
        H3DispositionEvidence::Clean {
            staged_max: u64::MAX,
            pending_floor: None
        }
    ));
    ingest_call(&mut guarded.scene, &init, init_pos);
    let seal = guarded.scene.seal().expect("init quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "ledger contact flushes"
    );
    assert_eq!(
        guarded.registry.joint_observations(7),
        before,
        "reclamation never re-enables semantic consumption or projection"
    );
}

/// C4: an unsealable completion with queued calls falls back in
/// order first. The staged PENDING Init replays (queuing S1-side)
/// before the completion reduces direct, so the completion routes to
/// its original instead of orphaning. S1 matches the direct twin.
#[test]
fn key_operation_c4_unsealable_with_queued_calls_falls_back_in_order() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // The PENDING Init stages and stays queued (no seal yet).
    let pending = ShapedS1::shaped("C_SignInit", CkRv::PENDING.0, RSA_PKCS, init_capture());
    let (pending_facts, pending_pos) = guarded.admit_shape(&pending);
    guarded.observe(&joint_key, pending_pos, pending_facts.clone());
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    // The completion is unsealable (frozen negative-only table) but
    // must not overtake the queued original. It rides a
    // fixture-minted H0 ordinal: the async completion is
    // p11scope-synthesized, not a PKCS#11 table function, so the
    // fixture cannot admit its shape; the S1 facts mirror the unit
    // carve-out exactly.
    let minted = guarded.scene.fixture.admit_function("C_SignInit");
    let complete_pos = minted.h0_ordinal();
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let complete_facts = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: pending_facts.session,
        target_function: target,
        capture: op_capture(),
        ts_ns: pending_facts.ts_ns.saturating_add(100),
        rv: CkRv::OK.0,
        authorized: true,
        unambiguous: true,
        attributable: true,
        ..SemanticCall::default()
    };
    guarded.observe(&joint_key, complete_pos, complete_facts.clone());
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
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
            (edge.calls(), edge.started(), edge.orphans()),
            (2, 1, 0),
            "the completion routes to its queued original"
        );
        let mut twin = EdgeSemantics::default();
        let mut twin_sink = Vec::new();
        for facts in [&pending_facts, &complete_facts] {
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

/// C5: registry loss disposes staged Joint custody and bars late
/// delivery. The queued Init disposes as history (shared tickets
/// released before publication); its late seal holds — no live
/// machine below the barrier. Definite completed history stands.
#[test]
fn key_operation_c5_loss_disposes_staged_and_bars_late_delivery() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Definite history: one completed Sign through Joint seals.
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
    // One more Init staged and queued below the coming barrier.
    let (facts, staged_at) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, staged_at, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "one queued call charged"
    );
    // The loss barrier sits above the queued call.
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
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "loss disposes and releases shared custody"
    );
    // Late seal for the disposed call: inert, no live machine below
    // the barrier.
    ingest_call(&mut guarded.scene, &init, staged_at);
    let seal = guarded.scene.seal().expect("init quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
        "calls below the loss barrier are disposed history"
    );
    assert_eq!(
        (
            guarded.edge_calls(joint_id),
            guarded.edge_started(joint_id),
            guarded.edge_completed(joint_id)
        ),
        (2, 1, 1),
        "definite completed history stands; nothing replayed below the barrier"
    );
}

/// C5: registry loss tees invalidation terminals and spares healthy
/// siblings. A's live machine ends Unknown with its key-use open
/// closed (never stuck active); completed history stands; B's live
/// machine continues and completes afterwards.
#[test]
fn key_operation_c5_loss_tees_terminals_and_spares_siblings() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let a_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(a_key.clone(), bootstrap);
    let (_, a_id) = guarded.register(1);
    let (b_key, _) = guarded.register(2);

    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    // A's definite history plus one live machine; B live alongside.
    assert_eq!(
        guarded.drive_joint(&a_key, a_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&a_key, a_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&a_key, a_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    guarded.drive_s1only(&b_key, &init);
    let barrier = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    guarded.registry.note_instance_semantic_loss(loss(
        Scope::Exact(a_key.clone()),
        position(guarded.domain, barrier),
        InstanceReason::SemanticLoss,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    // A's live machine ended Unknown; its open closed (teed); B live.
    // (A's Joint uses carry receipts without established metadata on
    // a first-observed key, so they row per-key under the `unknown`
    // metadata label; B's receipt-less direct use is unbound.)
    let observations = guarded.registry.joint_observations(13);
    let proved = observations
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .expect("Joint evidence retained");
    assert_eq!(
        (proved.completed, proved.unknown, proved.active),
        (1, 1, 0),
        "history stands and loss closes its open (teed)"
    );
    let sibling = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("sibling S1 accounted");
    assert_eq!(
        (sibling.completed, sibling.active),
        (0, 1),
        "sibling stays live"
    );
    // The healthy sibling continues and completes afterwards.
    guarded.drive_s1only(&b_key, &sign);
    let observations = guarded.registry.joint_observations(14);
    let row = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("Joint evidence retained");
    assert_eq!((row.completed, row.active), (1, 0));
}

/// C5: above-barrier staging survives loss; retirement disposes the
/// rest. A (below) disposes while B (above) stays queued for its
/// seal; A's seal mismatches B's head and holds. Retirement then
/// disposes the new queue and ends live S1 with terminals teed.
#[test]
fn key_operation_c5_above_barrier_survives_and_retirement_disposes() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Retirement, Scope, loss, position, retirement,
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Two queued Inits on distinct sessions with an ordinal gap.
    let mut init_a = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init_a.session = Some(7);
    let mut init_b = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init_b.session = Some(8);
    let (facts_a, pos_a) = guarded.admit_shape(&init_a);
    guarded.observe(&joint_key, pos_a, facts_a);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let gap = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    let (facts_b, pos_b) = guarded.admit_shape(&init_b);
    guarded.observe(&joint_key, pos_b, facts_b);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert!(pos_a < gap && gap < pos_b, "non-vacuous ordinal gap");
    assert_eq!(guarded.scene.adapter.ledger().staged(), 2);
    // Loss at the gap: A disposes, B stays queued.
    guarded.registry.note_instance_semantic_loss(loss(
        Scope::Exact(joint_key.clone()),
        position(guarded.domain, gap),
        InstanceReason::SemanticLoss,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "below-barrier disposes; above-barrier stays queued"
    );
    // A's seal mismatches B's head (distinct sessions) and holds;
    // B's seal replays its own head.
    ingest_call(&mut guarded.scene, &init_a, pos_a);
    let seal_a = guarded.scene.seal().expect("A quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal_a,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
        "disposed calls never replay against later heads"
    );
    ingest_call(&mut guarded.scene, &init_b, pos_b);
    let seal_b = guarded.scene.seal().expect("B quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal_b,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::ReplayedOne,
        "above-barrier calls keep their seals"
    );
    assert_eq!(guarded.edge_started(joint_id), 1, "B's machine live");
    // Retirement disposes a fresh queue and ends live S1 teed.
    let (facts_c, pos_c) = guarded.admit_shape(&init_a);
    guarded.observe(&joint_key, pos_c, facts_c);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1, "C queued");
    let retire_at = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    assert!(retire_at > pos_c, "non-vacuous: retirement above the queue");
    guarded.registry.retire_instance(retirement(
        Retirement::Exact(joint_key.clone()),
        position(guarded.domain, retire_at),
        InstanceReason::InstanceRetired,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "retirement disposes the owned queue"
    );
    ingest_call(&mut guarded.scene, &init_a, pos_c);
    let seal_c = guarded.scene.seal().expect("C quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal_c,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
        "retired queues never replay"
    );
    let observations = guarded.registry.joint_observations(15);
    let row = observations
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .expect("Joint evidence retained");
    assert_eq!(
        (row.unknown, row.active),
        (1, 0),
        "retirement ends live S1 with terminals teed"
    );
}

/// C5: retiring a caller whose staged Init+terminal pair was fully
/// observed preserves the definite completion as an unknown-key row
/// (the proof left with the caller; the S1 stands), while the
/// disposed calls still count as `record_lost` and live S1 is
/// untouched. Without preservation a workload of short-lived
/// callers reads zero rows with only a counted gap.
#[test]
fn key_operation_c5_retirement_preserves_observed_pair_as_unknown() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Retirement, position, retirement,
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Definite history first (it also retains the projection): one
    // completed Sign through Joint seals.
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
    // A second pair stages but no seal ever settles it: the caller
    // bursts, then exits.
    let (facts_init, pos_init) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, pos_init, facts_init);
    let (facts_sign, pos_sign) = guarded.admit_shape(&sign);
    guarded.observe(&joint_key, pos_sign, facts_sign);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        2,
        "the exiting pair is queued"
    );
    let retire_at = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    assert!(
        retire_at > pos_sign,
        "non-vacuous: retirement above the queue"
    );
    guarded.registry.retire_instance(retirement(
        Retirement::Exact(joint_key.clone()),
        position(guarded.domain, retire_at),
        InstanceReason::InstanceRetired,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "retirement disposes the owned queue"
    );
    assert_eq!(
        guarded.edge_calls(joint_id),
        2,
        "disposal never reduces through live S1"
    );
    // The observed completion rows unknown-key beside the counted
    // proof loss; the proved history stands.
    let observations = guarded.registry.joint_observations(16);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "authority_lost")
    );
    let preserved = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("the observed Init+terminal pair rows unknown-key");
    assert_eq!((preserved.completed, preserved.active), (1, 0));
    assert!(
        observations
            .key_operations
            .iter()
            .any(|row| row.category == "sign" && row.completed == 1),
        "the proved history stands beside the preserved row"
    );
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 2,
        }]
    );
}

/// C5 negative twin: a truncated staged Init (start observed, end
/// lost) rows no completion when its caller retires — only the
/// counted `record_lost` names it. Preservation never fabricates
/// terminals.
#[test]
fn key_operation_c5_retirement_truncated_init_rows_no_completion() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Retirement, position, retirement,
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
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
    // Only an Init stages before the exit: no completion observed.
    let (facts_init, pos_init) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, pos_init, facts_init);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let retire_at = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    assert!(
        retire_at > pos_init,
        "non-vacuous: retirement above the queue"
    );
    guarded.registry.retire_instance(retirement(
        Retirement::Exact(joint_key.clone()),
        position(guarded.domain, retire_at),
        InstanceReason::InstanceRetired,
    ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.edge_calls(joint_id), 2, "history only");
    let observations = guarded.registry.joint_observations(17);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "authority_lost")
    );
    assert!(
        observations
            .unknown_key_operations
            .iter()
            .find(|row| row.category == "sign" && row.reason == "unbound")
            .is_none_or(|row| row.completed == 0),
        "a start without its terminal never rows a completion"
    );
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 1,
        }]
    );
}
