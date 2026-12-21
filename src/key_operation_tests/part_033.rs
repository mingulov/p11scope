
/// One capable doom, then a use of the doomed key (`C_SignInit`) that
/// executed BEFORE the post-fence re-find (`C_FindObjects`) of the same
/// key, which mints the successor and reseeds the feed. `retire` runs
/// the staging step's stream-order rule on the use: its claim sits on
/// the dead predecessor, so the adapter accounts it there and the call
/// reduces as plain S1 instead of staging on the successor's Joint
/// feed. Returns the use's claim incarnation, whether the rule saw a
/// predecessor claim, and the successor's first two seal outcomes.
/// (This adapter scene keeps no H8 custody reservation, so the
/// original's retirement itself is pinned by the coordinator twin
/// `joint_quarantine_end_claims_follow_stream_order`.)
fn quarantine_end_preproof_use(retire: bool) -> (u32, bool, Vec<String>) {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const OLD_SESSION: u64 = 7;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    // Capable doom groundwork, then the moved seal-time cell voids.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    assert_eq!(scene.ingest(&outer), JournalDisposition::BeginAdmitted);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    let fence = failure.fence.expect("a void fences");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let _ = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    // The use executes first: it binds the dead key.
    let mut early = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    early.session = Some(OLD_SESSION);
    early.input0 = Some((OLD_KEY, 1));
    let (early_admitted, _, early_proof) = ingest_and_attest(&mut scene, &early);
    // Then the re-find proves the key again and mints the successor.
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, query_capture());
    find.session = Some(OLD_SESSION);
    find.find_handles = Some((vec![OLD_KEY], false));
    let (find_admitted, _, fresh_proof) = ingest_and_attest(&mut scene, &find);
    assert_ne!(fresh_proof, scene.proof, "the re-find mints the successor");
    let grant = SessionBirthGrant::scripted(
        fresh_proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    assert!(staging.reselect_joint(&fresh), "the fresh birth reseeds");
    let predecessor = scene.adapter.predecessor_claimed(&early_proof);
    if retire && predecessor {
        // The use reduces as plain S1; it never stages on the feed.
        scene
            .adapter
            .retire_predecessor_original(&early_admitted, &early_proof);
    } else {
        // Without the rule the use stages on the successor's feed.
        stage_admitted(&mut scene, &mut staging, &early_admitted);
    }
    stage_admitted(&mut scene, &mut staging, &find_admitted);
    scene.install_closure();
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
        scene.fixture.attachment().generation(),
    );
    let mut outcomes = Vec::new();
    for _ in 0..2 {
        let evidence = SessionBirthEvidence::scripted_for_receipt(&fresh);
        let mut births = ScriptedBirthSource::once(evidence);
        match scene.adapter.seal(
            &mut scene.model,
            &audit,
            &fresh,
            frontier,
            &mut births,
            &SteadyFaultCell(8),
        ) {
            Ok(success) => {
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
                outcomes.push(format!("{outcome:?}/{refused}"));
            }
            Err(failure) => outcomes.push(format!("{:?}", failure.gap)),
        }
    }
    (early_proof.incarnation_for_test(), predecessor, outcomes)
}

/// A use that executed before the post-fence re-find stays with the
/// dead predecessor (incarnation 0); only the re-find and later calls
/// are the successor's. Failure twin: staged on the reseeded Joint feed,
/// the use is solely dead-claimed, so the successor's seal never
/// converts it and holds every later call behind it (`Held`, then no
/// sealable bound: the live audit no-progress abandon). Fixed twin: the
/// stream-order rule finds the predecessor claim, the use reduces as
/// plain S1 off the feed, and the re-find seals and replays.
#[test]
fn key_operation_quarantine_end_preproof_use_stays_with_predecessor() {
    let (incarnation, predecessor, outcomes) = quarantine_end_preproof_use(false);
    assert_eq!(incarnation, 0, "the earlier use binds the dead key");
    assert!(predecessor, "its claim is the predecessor's");
    assert_eq!(
        outcomes,
        ["Held/0", "BoundNotReady"],
        "staged on the successor, the use holds its seal"
    );
    let (incarnation, predecessor, outcomes) = quarantine_end_preproof_use(true);
    assert_eq!(incarnation, 0, "the earlier use binds the dead key");
    assert!(predecessor, "the rule sees the predecessor claim");
    assert_eq!(
        outcomes[0], "ReplayedOne/0",
        "the successor's re-find seals and replays"
    );
}

/// Handle reuse during the void: the provider recycles the same
/// numeric handle for a post-fence creation. The re-created object
/// re-proves onto its own fresh row; the voided row freezes with
/// its pre-void count, never joined by handle number.
#[test]
fn key_operation_quarantine_end_handle_reuse_binds_fresh_row() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const OLD_SESSION: u64 = 7;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let old_object = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the healthy sign attributes")
        .object;

    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );

    // Post-fence creation recycles the same numeric handle.
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    let (create_admitted, _, fresh_proof) = ingest_and_attest(&mut scene, &create);
    assert_ne!(
        fresh_proof, scene.proof,
        "the re-creation mints a fresh incarnation"
    );
    let grant = SessionBirthGrant::scripted(
        fresh_proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    assert!(staging.reselect_joint(&fresh), "the fresh birth reseeds");
    stage_admitted(&mut scene, &mut staging, &create_admitted);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
        &fresh,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    prepare_call(&mut scene, &mut staging, &init);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &sign);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let sign_rows: Vec<_> = committed
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(
        sign_rows.iter().map(|row| row.completed).sum::<u64>(),
        2,
        "healthy and recycled-handle signs attribute: {:?}",
        committed.key_operations
    );
    let mut objects: Vec<_> = sign_rows.iter().map(|row| row.object).collect();
    objects.sort_unstable();
    objects.dedup();
    assert_eq!(
        objects.len(),
        2,
        "the recycled handle binds its own fresh row: {:?}",
        committed.key_operations
    );
    let frozen = sign_rows
        .iter()
        .find(|row| row.object == old_object)
        .expect("the voided row stands");
    assert_eq!(frozen.completed, 1, "the voided row freezes");
}

/// Session and logout changes across the void: post-fence use of
/// the same numeric session first-observes a fresh session
/// incarnation, and a post-fence logout plus re-find binds yet
/// another fresh row. Pre-void rows freeze; nothing joins across
/// the fence by handle number.
#[test]
fn key_operation_quarantine_end_session_reuse_binds_fresh_rows() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const OLD_SESSION: u64 = 7;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let old_object = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the healthy sign attributes")
        .object;

    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );

    // Re-find in the same numeric session: a fresh session
    // incarnation binds fresh rows.
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, query_capture());
    find.session = Some(OLD_SESSION);
    find.find_handles = Some((vec![OLD_KEY], false));
    let (find_admitted, _, fresh_proof) = ingest_and_attest(&mut scene, &find);
    assert_ne!(
        fresh_proof, scene.proof,
        "the re-find mints a fresh incarnation"
    );
    let grant = SessionBirthGrant::scripted(
        fresh_proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    assert!(staging.reselect_joint(&fresh), "the fresh birth reseeds");
    stage_admitted(&mut scene, &mut staging, &find_admitted);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &find,
        &fresh,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    prepare_call(&mut scene, &mut staging, &init);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &sign);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    // A post-fence logout retires the fresh views; the re-find after
    // it binds yet another fresh row.
    let mut logout = ShapedS1::shaped("C_Logout", CkRv::OK.0, 0, 0);
    logout.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &logout);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &logout,
        &fresh,
    );
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, query_capture());
    find.session = Some(OLD_SESSION);
    find.find_handles = Some((vec![OLD_KEY], false));
    prepare_call(&mut scene, &mut staging, &find);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &find,
        &fresh,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    prepare_call(&mut scene, &mut staging, &init);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
        &fresh,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    prepare_call(&mut scene, &mut staging, &sign);
    seal_reentered(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
        &fresh,
    );

    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let sign_rows: Vec<_> = committed
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(
        sign_rows.iter().map(|row| row.completed).sum::<u64>(),
        3,
        "healthy, re-found and post-logout signs attribute: {:?}",
        committed.key_operations
    );
    let mut objects: Vec<_> = sign_rows.iter().map(|row| row.object).collect();
    objects.sort_unstable();
    objects.dedup();
    assert_eq!(
        objects.len(),
        3,
        "every era binds its own row: {:?}",
        committed.key_operations
    );
    let frozen = sign_rows
        .iter()
        .find(|row| row.object == old_object)
        .expect("the voided row stands");
    assert_eq!(frozen.completed, 1, "the voided row freezes");
}

/// Without a re-find the signer stays honestly unknown: steady
/// post-void Signs never mint, never reseed, and reduce as
/// unknown-key rows with the void gap named.
#[test]
fn key_operation_quarantine_end_without_refind_stays_unknown() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::key_operation_projection::producer::commit;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const OLD_SESSION: u64 = 7;

    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(OLD_SESSION);
    create.result = Some(OLD_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init.session = Some(OLD_SESSION);
    init.input0 = Some((OLD_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &init,
    );
    let mut sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign.session = Some(OLD_SESSION);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &sign,
    );

    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut joint,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
                | crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the void ends the segment: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);

    // Steady post-void Signs: no mint, no reseed.
    for _ in 0..2 {
        let mut init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        init.session = Some(OLD_SESSION);
        init.input0 = Some((OLD_KEY, 1));
        let admitted = admit_call_input(&mut scene, &init);
        let bound = scene.adapter.attest_key(&admitted).expect("call attests");
        assert_eq!(bound, scene.proof, "steady Signs rebind the dead key");
    }
    assert_eq!(staging.mode(), FeedMode::S1Only, "no reseed without proof");
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let sign_rows: Vec<_> = committed
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(
        sign_rows.iter().map(|row| row.completed).sum::<u64>(),
        1,
        "only the healthy sign attributes: {:?}",
        committed.key_operations
    );
}

/// A fault-voided feed reseeds too: fault changes never resume onto the
/// old receipt (no clean point on the fenced segment), but a fresh birth
/// at the fence starts a new Joint segment. Only a new birth recovers.
#[test]
fn key_operation_reseed_after_fenced_fault_change_succeeds() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let mut failure = scene.adapter.scripted_failure(
        JournalGap::FaultChanged,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut edge,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
        ),
        "fault change disposes: {outcome:?}"
    );
    assert!(!staging.resume_joint(), "a faulted segment never resumes");
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        staging.reselect_joint(&fresh),
        "a fresh birth at the fence reseeds the faulted feed"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
}

/// A fenced fallback reseeds as well: the ingest-break void replays staged
/// calls as unknown-key rows and ends the segment; a fresh receipt at the
/// fence resumes Joint with the replay still counted.
#[test]
fn key_operation_reseed_after_fenced_ingest_break_succeeds() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let mut failure = scene.adapter.scripted_failure(
        JournalGap::IngestBreakLoss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &scene.model,
        scene.adapter.ledger_mut(),
        &mut edge,
        &mut keyuse,
        instance,
        &mut sink,
        None,
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
        ),
        "the ingest break replays: {outcome:?}"
    );
    assert!(!staging.resume_joint(), "below the fence never resumes");
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        staging.reselect_joint(&fresh),
        "a fresh receipt at the fence reseeds the fallen-back feed"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(staging.fallback_replayed(), 1);
}
