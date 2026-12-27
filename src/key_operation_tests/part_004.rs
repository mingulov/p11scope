/// G11/H9-§1: staging is bounded (N/N+1 backpressures), open
/// terminals hold without replay, and correlation breaks refuse
/// loudly with staging intact.
#[test]
fn key_operation_joint_staging_bounds() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    use crate::semantics_key_use::JOINT_STAGING_CAPACITY;

    // --- N/N+1: 1,024 stage, the 1,025th backpressures. ---
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for position in 1..=JOINT_STAGING_CAPACITY as u64 {
        let facts = SemanticCall {
            function: "C_Sign".into(),
            ts_ns: position,
            ..SemanticCall::default()
        };
        let origin = EffectOrigin::from(&facts);
        staging
            .stage(facts, origin, position, scene.adapter.ledger_mut())
            .expect("N stages");
    }
    assert_eq!(staging.staged_len(), JOINT_STAGING_CAPACITY);
    let facts = SemanticCall {
        function: "C_Sign".into(),
        ..SemanticCall::default()
    };
    let origin = EffectOrigin::from(&facts);
    assert_eq!(
        staging.stage(
            facts,
            origin,
            JOINT_STAGING_CAPACITY as u64 + 1,
            scene.adapter.ledger_mut()
        ),
        Err(StagingRefusal::Full)
    );
    assert_eq!(staging.staged_len(), JOINT_STAGING_CAPACITY);

    // --- An open terminal holds: begin-only seals settle the call
    // without its END, and nothing replays until the END seals. ---
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let call = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    attest_and_stage(&mut scene, &mut staging, &call);
    scene.sequence += 1;
    let fid = crate::kinds::function_id(call.name).unwrap();
    let begin = begin_bytes_shaped(
        scene.thread,
        scene.sequence,
        fid,
        0,
        (COOKIE, EXEC),
        SESSION,
        call.mechanism,
        call.capture,
        None,
        None,
        call.flags,
    );
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let success = scene.seal().expect("begin-only quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(success.prefix.settled()[0].end_cut.is_none());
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
    assert_eq!(outcome, SealApplyOutcome::Held);
    assert_eq!(refused, 0);
    assert_eq!(joint.calls(), 0, "open terminal reduces nothing");
    assert_eq!(staging.staged_len(), 1);
    assert_eq!(staging.correlation_refusals(), 0, "a hold is not a refusal");
    // The END lands: the same head replays exactly once.
    assert_eq!(
        scene.ingest(&end_bytes_absent(&begin, CkRv::OK.0, ENTRY_NS + 60)),
        JournalDisposition::EndStaged
    );
    let success = scene.seal().expect("terminal quantum seals");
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
    assert_eq!(joint.calls(), 1);
    assert_eq!(staging.reduced(), 1);

    // Legacy scalar algorithm input refuses multicall. The genuine frame
    // key_operation_joint_batch_replays_exact_order covers production batching
    // with its original actual-End steps and shared bounded work cursor.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    for call in sign_flow().into_iter().take(2) {
        prepare_call(&mut scene, &mut staging, &call);
    }
    let success = scene.seal().expect("two-call quantum seals");
    assert_eq!(success.prefix.settled().len(), 2);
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
    assert_eq!(outcome, SealApplyOutcome::Held);
    assert_eq!(refused, 0);
    assert_eq!(staging.correlation_refusals(), 1);
    assert_eq!(staging.staged_len(), 2, "refusal keeps staging");
    assert_eq!(joint.calls(), 0);

    // --- A settled-but-never-staged call refuses on function. ---
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    attest_and_stage(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    attest_and_ingest(
        &mut scene,
        &ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let success = scene.seal().expect("quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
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
    assert_eq!(outcome, SealApplyOutcome::Held);
    assert_eq!(staging.correlation_refusals(), 1);
    assert_eq!(staging.staged_len(), 1);
    assert_eq!(joint.calls(), 0);
}

/// G11/H9-§1: transient seal failures retry untouched, H3's own loss
/// degrades, and post-degradation seal outcomes are inert.
#[test]
fn key_operation_joint_retry_and_degraded_inert() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    // --- H3Pending retries: staging and reducer untouched. ---
    let mut run = JointRun::new();
    run.prepare(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    run.scene.install_closure();
    let frontier = run.scene.adapter.consumed_frontier();
    let consumed = run.scene.adapter.consumed_through_for_test();
    let audit = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(consumed),
        run.scene.fixture.attachment().generation(),
        consumed + 10,
    );
    let fresh = SessionBirthEvidence::scripted_for_receipt(&run.bootstrap);
    let cell = SteadyFaultCell(7);
    let mut births = ScriptedBirthSource::once(fresh);
    let failure = run
        .scene
        .adapter
        .seal(
            &mut run.scene.model,
            &audit,
            &run.bootstrap,
            frontier,
            &mut births,
            &cell,
        )
        .expect_err("short H3 coverage pends");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    let (outcome, refused) = run.apply_failure(&failure);
    assert_eq!(outcome, FailureApplyOutcome::Retried);
    assert_eq!(refused, 0);
    assert_eq!(run.staging.mode(), FeedMode::Joint);
    assert_eq!(run.staging.staged_len(), 1);
    assert_eq!(run.joint.calls(), 0);

    // --- H3's own loss barrier degrades through the fallback gap. ---
    let mut run = JointRun::new();
    for call in sign_flow().into_iter().take(2) {
        run.prepare(&call);
    }
    run.scene.install_closure();
    // Own established domain, deliberately invalid birth cut: a proof
    // refusal scopes fallback here; a foreign request must remain inert.
    let refused_bootstrap = BootstrapReceipt::scripted(
        run.scene.proof,
        BirthKind::ExecMarker,
        u64::MAX,
        run.scene.fixture.attachment().generation(),
    );
    let frontier = run.scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(run.scene.adapter.consumed_through_for_test()),
        run.scene.fixture.attachment().generation(),
    );
    let fresh = SessionBirthEvidence::scripted_for_receipt(&refused_bootstrap);
    let cell = SteadyFaultCell(7);
    let mut births = ScriptedBirthSource::once(fresh);
    let failure = run
        .scene
        .adapter
        .seal(
            &mut run.scene.model,
            &audit,
            &refused_bootstrap,
            frontier,
            &mut births,
            &cell,
        )
        .expect_err("own birth proof mismatches");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    let mut loss_source = ScriptedH3Source::once(H3DispositionEvidence::scripted_loss(5));
    let (outcome, refused) = run.staging.apply_algorithm_failure_for_test(
        &failure,
        &mut loss_source,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::Degraded { disposed: 2 });
    assert_eq!(refused, 0);
    assert_eq!(run.staging.history_disposed(), 2);
    assert_eq!(run.staging.mode(), FeedMode::S1Only);
    assert_eq!(run.joint.calls(), 0, "loss disposes without reducing");

    // --- Post-degradation outcomes are inert, never touching S1Only. ---
    let calls_before = run.joint.calls();
    let (outcome, refused) = run.staging.apply_algorithm_failure_for_test(
        &failure,
        &mut loss_source,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::Ignored);
    assert_eq!(refused, 0);
    assert_eq!(run.joint.calls(), calls_before);
    // A stray seal settling a real call still holds via the mode
    // guard without counting a correlation refusal.
    attest_and_ingest(
        &mut run.scene,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let stray = run
        .scene
        .seal()
        .expect("H8 still seals; H9 no longer consumes");
    assert!(
        !stray.prefix.settled().is_empty(),
        "stray seal settles real calls the degraded feed ignores"
    );
    let (outcome, refused) = run.staging.apply_seal(
        &stray,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::Held);
    assert_eq!(refused, 0);
    assert_eq!(run.staging.correlation_refusals(), 0);
    assert_eq!(run.joint.calls(), calls_before);
}

/// G11/H9-§1: a bounded-abandonment quantum replays its definite S1
/// payload (the abandonment bounds only the object outcome, never
/// the completed H3 observation).
#[test]
fn key_operation_abandoned_quantum_replays_s1() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    let call = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, _) = attest_and_stage(&mut scene, &mut staging, &call);
    scene.sequence += 1;
    let fid = crate::kinds::function_id(call.name).unwrap();
    let begin = begin_bytes_shaped(
        scene.thread,
        scene.sequence,
        fid,
        0,
        (COOKIE, EXEC),
        SESSION,
        call.mechanism,
        call.capture,
        None,
        None,
        call.flags,
    );
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, CkRv::OK.0)),
        JournalDisposition::ReturnObserved
    );
    assert_eq!(
        scene.ingest(&abandon_bytes(
            scene.thread,
            scene.sequence,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged
    );
    let success = scene.seal().expect("bounded-abandon quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(success.prefix.settled()[0].abandoned);
    let (outcome, refused) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut joint_sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    assert_eq!(refused, 0);
    let origin = EffectOrigin::from(&facts);
    direct.observe_with_effects(&facts, &origin, &mut direct_sink);
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_s1_equal(&joint, &direct);
    assert_eq!((joint.started(), joint.completed()), (1, 0));
}

/// G29/H9-§2: the S1 matrix (failed Init, size query, too-small
/// retry, multipart, message context, cancellation) holds
/// N3: proof-only fallback invalidates before it replays: the
/// seal failure's retirement effects close the open key association
/// first, so the replayed S1 terminal cannot complete a now-unproved
/// binding — earlier completed history stands, and the primary S1
/// outcome routes once to the unknown-key summary.
#[test]
fn key_operation_fallback_invalidates_before_replay() {
    let mut run = JointRun::new();
    run.create_and_query(&RSA_2048_CELLS);
    run.drive(&ShapedS1::shaped(
        "C_SignInit",
        CkRv::OK.0,
        RSA_PKCS,
        init_capture(),
    ));
    // The terminal stages; then proof fails while the model retires
    // the key (loss): the fallback must invalidate first.
    let terminal = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    attest_and_stage(&mut run.scene, &mut run.staging, &terminal);
    let effects = run.scene.model.invalidate(
        crate::semantics_objects::AffectedScope::Capture,
        crate::semantics_objects::ObjectGap::Loss,
        run.scene.adapter.ledger_mut(),
    );
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Retired { .. }
        )),
        "non-vacuous: invalidation retires the key"
    );
    let failure =
        run.scene
            .adapter
            .scripted_failure(JournalGap::ClosureStale, &run.bootstrap, effects);
    let (outcome, _) = run.apply_failure(&failure);
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 1 });
    assert_eq!(run.joint.completed(), 1, "proof-only loss preserves S1");
    let committed = commit(1, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    assert!(
        committed
            .key_operations
            .iter()
            .all(|row| row.completed == 0),
        "fallback must not complete a now-unproved key binding: {:?}",
        committed.key_operations
    );
    let lost = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("earlier association history stands");
    assert_eq!((lost.started, lost.key_join_lost), (1, 1));
    let terminal = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the primary S1 outcome routes once to unknown-key");
    assert_eq!(terminal.completed, 1);
}

/// N3 remainder (fix round 2): a held multi-call quantum still
/// applies its qualified invalidations. The two-call seal (terminal
/// and destroy) holds S1 replay — H9 runs no batching — but the
/// destroyed key's open association closes at invalidation time
/// (active 0, lost 1), never held with the replay. The eventual
/// fallback terminal then routes once to unknown-key.
#[test]
fn key_operation_n3_held_multicall_applies_invalidations() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    let mut run = JointRun::new();
    // Ground the key with its label, then open one proved use.
    run.create_and_query(&RSA_2048_CELLS);
    run.drive(&ShapedS1::shaped(
        "C_SignInit",
        CkRv::OK.0,
        RSA_PKCS,
        init_capture(),
    ));
    let calls_before = run.joint.calls();
    let committed = commit(1, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("one open proved use");
    assert_eq!(
        (row.active, row.key_join_lost),
        (1, 0),
        "precondition: the Init association is live"
    );

    // The terminal plus the destroy settle in one quantum: replay
    // holds, the invalidation must not.
    run.prepare(&ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()));
    run.prepare(&ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0));
    let success = run.scene.seal().expect("two-call quantum seals");
    assert_eq!(success.prefix.settled().len(), 2);
    let (outcome, refused) = run.staging.apply_seal(
        &success,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::Held);
    assert_eq!(refused, 0);
    assert_eq!(
        run.staging.staged_len(),
        2,
        "the held quantum keeps staging"
    );
    assert_eq!(
        run.joint.calls(),
        calls_before,
        "the held quantum replays nothing"
    );
    let committed = commit(2, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("earlier association history stands");
    assert_eq!(
        (row.active, row.key_join_lost),
        (0, 1),
        "invalidation closes authority when it occurs"
    );

    // The eventual primary outcome still routes once (fallback).
    let failure = run.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &run.bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let (outcome, _) = run.apply_failure(&failure);
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 2 });
    let committed = commit(3, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let proved = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("earlier association history stands");
    assert_eq!((proved.completed, proved.key_join_lost), (0, 1));
    let terminal = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the eventual primary outcome routes once to unknown-key");
    assert_eq!(terminal.completed, 1);
}

/// N3 remainder (fix round 2): failure-completeness holds still
/// apply their qualified invalidations. HeldForCompleteness and
/// Retried keep staging and S1 intact while the retired association
/// closes immediately; the later fallback still routes once.
#[test]
fn key_operation_n3_held_failure_paths_apply_invalidations() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let instance = RegistryInstanceId::from_raw(3);
    // --- HeldForCompleteness: proof-only gap, incomplete H3. ---
    let mut run = JointRun::new();
    run.create_and_query(&RSA_2048_CELLS);
    run.drive(&ShapedS1::shaped(
        "C_SignInit",
        CkRv::OK.0,
        RSA_PKCS,
        init_capture(),
    ));
    let terminal = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    attest_and_stage(&mut run.scene, &mut run.staging, &terminal);
    let calls_before = run.joint.calls();
    let effects = run.scene.model.invalidate(
        crate::semantics_objects::AffectedScope::Capture,
        crate::semantics_objects::ObjectGap::Loss,
        run.scene.adapter.ledger_mut(),
    );
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Retired { .. }
        )),
        "non-vacuous: invalidation retires the key"
    );
    let failure =
        run.scene
            .adapter
            .scripted_failure(JournalGap::ClosureStale, &run.bootstrap, effects);
    let mut pending = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean_pending(
        u64::MAX,
        Some(1),
    ));
    let (outcome, refused) = run.staging.apply_algorithm_failure_for_test(
        &failure,
        &mut pending,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::HeldForCompleteness);
    assert_eq!(refused, 0);
    assert_eq!(
        run.staging.staged_len(),
        1,
        "completeness holds keep staging"
    );
    assert_eq!(
        run.joint.calls(),
        calls_before,
        "completeness holds reduce nothing"
    );
    let committed = commit(1, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("earlier association history stands");
    assert_eq!(
        (row.active, row.key_join_lost),
        (0, 1),
        "invalidation closes authority when it occurs"
    );
    // The later fallback still routes the primary outcome once.
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let failure = run.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &run.bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let (outcome, _) = run.staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &run.scene.model,
        run.scene.adapter.ledger_mut(),
        &mut run.joint,
        &mut run.keyuse,
        instance,
        &mut run.sink,
        None,
    );
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 1 });
    let committed = commit(2, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let terminal = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the eventual primary outcome routes once to unknown-key");
    assert_eq!(terminal.completed, 1);

    // --- Retried: transient gaps wait, but never swallow the
    // refusal's own invalidations. ---
    let mut run = JointRun::new();
    run.create_and_query(&RSA_2048_CELLS);
    run.drive(&ShapedS1::shaped(
        "C_SignInit",
        CkRv::OK.0,
        RSA_PKCS,
        init_capture(),
    ));
    let terminal = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    attest_and_stage(&mut run.scene, &mut run.staging, &terminal);
    let calls_before = run.joint.calls();
    let effects = run.scene.model.invalidate(
        crate::semantics_objects::AffectedScope::Capture,
        crate::semantics_objects::ObjectGap::Loss,
        run.scene.adapter.ledger_mut(),
    );
    let failure =
        run.scene
            .adapter
            .scripted_failure(JournalGap::H3Pending, &run.bootstrap, effects);
    let (outcome, refused) = run.apply_failure(&failure);
    assert_eq!(outcome, FailureApplyOutcome::Retried);
    assert_eq!(refused, 0);
    assert_eq!(run.staging.staged_len(), 1, "retries keep staging");
    assert_eq!(run.joint.calls(), calls_before, "retries reduce nothing");
    let committed = commit(3, &[&run.staging], &run.scene.model.project(), &run.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("earlier association history stands");
    assert_eq!(
        (row.active, row.key_join_lost),
        (0, 1),
        "retries never swallow invalidations"
    );
}
