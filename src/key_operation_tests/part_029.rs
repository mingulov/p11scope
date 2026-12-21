
/// Valid copy/find outputs through seal (finding 3): a valid COPY
/// result mints a distinct incarnation with source-reference (not
/// key-use) accounting; valid FIND lists first-observe unseen keys
/// with unknown birth; established metadata and subsequent keyed uses
/// of each returned object commit. Twins prove removing the output
/// removes the rows. M6/M7 (dropping conversion) must fail here.
#[test]
fn key_operation_lifecycle_copy_find_outputs_through_seal() {
    use crate::semantics_objects::{Birth, CreationFamily, Lifetime, ObjectGap, ViewOrigin};
    const COPY_KEY: u64 = 0xB1B1_B1B1_B1B1_B1B1;
    const FIND_A: u64 = 0xC1C1_C1C1_C1C1_C1C1;
    const FIND_B: u64 = 0xC2C2_C2C2_C2C2_C2C2;
    // Part A: valid COPY through the conversion seam.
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
    let mut copy = ShapedS1::shaped("C_CopyObject", CkRv::OK.0, 0, 0);
    copy.input0 = Some((CREATED_KEY, 1));
    copy.copy_result = Some(COPY_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &copy,
    );
    let projection = scene.model.project();
    assert_eq!(projection.objects.len(), 2, "copy mints a second view");
    let source = projection
        .objects
        .iter()
        .find(|view| matches!(view.origin, ViewOrigin::Created(CreationFamily::Create)))
        .expect("source view stands");
    let copied = projection
        .objects
        .iter()
        .find(|view| matches!(view.origin, ViewOrigin::Created(CreationFamily::Copy)))
        .expect("copy view mints through conversion");
    assert_ne!(source.id, copied.id, "distinct incarnations");
    assert_eq!(source.references, 1, "copy reads its source once");
    assert_eq!(source.key_uses, 0, "copy is not a key use");
    assert!(
        matches!(copied.birth, Birth::Observed { .. }),
        "copy birth is observed"
    );
    assert!(matches!(copied.lifetime, Lifetime::Live));
    // Established metadata on the returned copy, then a keyed use.
    let mut get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    get.input0 = Some((COPY_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    // Subsequent keyed use of the returned copy object.
    let mut sign_init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    sign_init.input0 = Some((COPY_KEY, 1));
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
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("copy-key use rows proved");
    assert_eq!((row.started, row.completed), (1, 1));
    assert_eq!(committed.objects.len(), 2);
    // Part B: valid FIND through the seam, then use of a found key.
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
    let projection = scene.model.project();
    assert_eq!(
        projection.objects.len(),
        3,
        "two found keys first-observe alongside the created one"
    );
    let found: Vec<_> = projection
        .objects
        .iter()
        .filter(|view| matches!(view.origin, ViewOrigin::FirstObserved))
        .collect();
    assert_eq!(found.len(), 2, "both handles first-observe");
    for view in &found {
        assert_eq!(view.birth, Birth::Unknown, "found birth is unknown");
        assert!(matches!(view.lifetime, Lifetime::Live));
    }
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
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("found-key use rows proved");
    assert_eq!((row.started, row.completed), (1, 1));
    // Part C: find counts 0, 8 and truncated-8 through the seam.
    for (handles, truncated, expect_new, expect_gap) in [
        (vec![], false, 0usize, false),
        (
            vec![
                0xD1D1_D1D1_D1D1_D1D1,
                0xD2D2_D2D2_D2D2_D2D2,
                0xD3D3_D3D3_D3D3_D3D3,
                0xD4D4_D4D4_D4D4_D4D4,
                0xD5D5_D5D5_D5D5_D5D5,
                0xD6D6_D6D6_D6D6_D6D6,
                0xD7D7_D7D7_D7D7_D7D7,
                0xD8D8_D8D8_D8D8_D8D8,
            ],
            false,
            8usize,
            false,
        ),
        (
            vec![
                0xE1E1_E1E1_E1E1_E1E1,
                0xE2E2_E2E2_E2E2_E2E2,
                0xE3E3_E3E3_E3E3_E3E3,
                0xE4E4_E4E4_E4E4_E4E4,
                0xE5E5_E5E5_E5E5_E5E5,
                0xE6E6_E6E6_E6E6_E6E6,
                0xE7E7_E7E7_E7E7_E7E7,
                0xE8E8_E8E8_E8E8_E8E8,
            ],
            true,
            8usize,
            true,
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
        let gaps_before = scene.model.project().gap(ObjectGap::OutputUnreadable);
        let mut find = ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, 0);
        find.find_handles = Some((handles.clone(), truncated));
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &find,
        );
        let projection = scene.model.project();
        assert_eq!(
            projection.objects.len(),
            1 + expect_new,
            "find with {} handles (truncated={truncated})",
            handles.len()
        );
        assert_eq!(
            projection.gap(ObjectGap::OutputUnreadable) > gaps_before,
            expect_gap,
            "truncation gap iff truncated"
        );
    }
    // Part D: unreadable/absent/failed twins invent nothing.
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
    // Unknown copy output.
    let mut copy = ShapedS1::shaped("C_CopyObject", CkRv::OK.0, 0, 0);
    copy.input0 = Some((CREATED_KEY, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &copy,
    );
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "unknown copy output mints nothing"
    );
    // Failed copy with a valid result word still mints nothing.
    let mut copy = ShapedS1::shaped("C_CopyObject", CkRv::FUNCTION_FAILED.0, 0, 0);
    copy.input0 = Some((CREATED_KEY, 1));
    copy.copy_result = Some(COPY_KEY);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &copy,
    );
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "failed copy mints nothing"
    );
    // Unknown find output.
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_FindObjectsInit", CkRv::OK.0, 0, 0),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_FindObjects", CkRv::OK.0, 0, 0),
    );
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "unknown find invents nothing"
    );
    // Failed find with valid handles still invents nothing.
    let mut find = ShapedS1::shaped("C_FindObjects", CkRv::FUNCTION_FAILED.0, 0, 0);
    find.find_handles = Some((vec![FIND_A], false));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &find,
    );
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "failed find invents nothing"
    );
}

/// Finding 2 — INCOMPLETE (pending 6.04 sealed era issuance):
/// successful finalize ends the old era through its seal; a successor
/// Initialize on the ended domain is refused at conversion — no fresh
/// sealed `init_era` is constructed or propagated here. The old rows
/// stay access-ended, the refused quantum changes nothing, and the
/// commit stays honest. Successful reinitialize through the owning
/// journal/seal is NOT delivered by 607a; see `docs/schema/inventory-v1.md`.
#[test]
fn key_operation_lifecycle_reinitialize_successor_blocked_pending_sealed_era() {
    use crate::semantics_objects::{Lifetime, ObjectGap};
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
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Finalize", CkRv::OK.0, 0, 0),
    );
    let projection = scene.model.project();
    assert!(
        projection
            .objects
            .iter()
            .all(|view| matches!(view.lifetime, Lifetime::AccessEnded(ObjectGap::Finalize))),
        "old era access-ended"
    );
    assert_eq!(projection.objects.len(), 1, "only the old row exists");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    assert_eq!(committed.objects[0].lifetime, "access_ended");
    assert_eq!(committed.objects[0].lifetime_reason, Some("finalize"));
    // A successor Initialize admitted against the ended domain is
    // refused at conversion: nothing joins across the split, and no
    // successor domain is minted here.
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_Initialize", CkRv::OK.0, 0, 0),
    );
    let failure = scene
        .seal()
        .expect_err("no successor joins across the split");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    let projection = scene.model.project();
    assert_eq!(
        projection.objects.len(),
        1,
        "the refused quantum mints no successor"
    );
    assert!(
        projection
            .objects
            .iter()
            .all(|view| matches!(view.lifetime, Lifetime::AccessEnded(ObjectGap::Finalize))),
        "the refused quantum changes nothing"
    );
    // Same raw words in a later quantum are likewise refused (the
    // first refusal taints the key, so the second reports taint):
    // old tickets stay stale, never resurrected.
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let failure = scene.seal().expect_err("old-domain calls stay refused");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "no resurrection under reused words"
    );
}

/// Fail-visible C4: an ordered staging fallback ends the Joint feed and
/// names that ending for its caller (`joint_fallback_<cause>`), so the
/// section's `proof_refused_fallback` never stands without a cause.
/// Staging itself, and an S1Only sibling, name nothing.
#[test]
fn key_operation_joint_ordered_fallback_names_its_cause() {
    fn ended(guarded: &GuardedScene) -> Vec<(Option<CallerId>, String)> {
        guarded
            .registry
            .gaps()
            .iter()
            .cloned()
            .chain(guarded.registry.staged_gaps_for_test())
            .filter(|gap| gap.subject == "Joint key operations unavailable; retained S1")
            .map(|gap| (gap.caller, gap.reason))
            .collect()
    }
    fn queued_joint(guarded: &mut GuardedScene, router: u64) -> (InstanceKey, RegistryInstanceId) {
        let bootstrap = guarded.scene.bootstrap();
        let key = guarded.key(router);
        assert!(
            guarded
                .registry
                .install_joint_receipt(key.clone(), bootstrap)
        );
        let (_, id) = guarded.register(router);
        let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (facts, position) = guarded.admit_shape(&init);
        guarded.observe(&key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
        assert_eq!(
            guarded.registry.feed_mode_for_test(id),
            Some(FeedMode::Joint)
        );
        (key, id)
    }

    // No H8 owner with a queued call.
    let mut guarded = GuardedScene::new();
    let (key, id) = queued_joint(&mut guarded, 1);
    let (_, sibling_id) = guarded.register(2);
    assert_eq!(
        guarded.registry.feed_mode_for_test(sibling_id),
        Some(FeedMode::S1Only)
    );
    assert!(ended(&guarded).is_empty(), "staging ends nothing");
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, position) = guarded.admit_shape(&sign);
    guarded.observe(&key, position, facts);
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );
    assert_eq!(
        ended(&guarded),
        [(Some(guarded.caller), "joint_fallback_no_owner".to_string())],
        "the ownerless fallback is named once, for its caller"
    );

    // A frozen byte pool refuses staging: Full.
    let mut guarded = GuardedScene::new();
    let (key, id) = queued_joint(&mut guarded, 1);
    guarded.scene.adapter.ledger_mut().set_byte_limit(0);
    let (facts, position) = guarded.admit_shape(&sign);
    guarded.observe(&key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );
    assert_eq!(
        ended(&guarded),
        [(
            Some(guarded.caller),
            "joint_fallback_staging_full".to_string()
        )],
        "the capacity fallback is named once, for its caller"
    );

    // An unsealable completion behind a queued call (the by-design
    // carve-out with queued calls): ordered fallback first.
    let mut guarded = GuardedScene::new();
    let (key, id) = queued_joint(&mut guarded, 1);
    let mut complete = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        target_function: crate::kinds::function_id("C_SignInit").unwrap(),
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    complete.rv = CkRv::OK.0;
    guarded.observe(&key, 1_000_000, complete);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );
    assert_eq!(
        ended(&guarded),
        [(
            Some(guarded.caller),
            "joint_fallback_unsealable".to_string()
        )],
        "the unsealable fallback is named once, for its caller"
    );
}

/// Joint never stops as a whole for an info call: a staged call, then
/// a proved-irrelevant info call (`C_GetSlotInfo`) before the seal,
/// then sign. The info call touches nothing the proof relies on
/// (its endpoint class says so), so it must not force the ordered
/// fallback: the feed stays Joint, the staged init and the sign
/// settle through their seals, and no fallback ending is named.
#[test]
fn key_operation_info_call_before_seal_keeps_joint_feed() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);

    // Stage the init; it stays queued (no seal yet).
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (init_facts, init_pos) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, init_pos, init_facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);

    // The info call arrives before the seal. It rides a
    // fixture-minted H0 ordinal (info calls are not attested
    // shapes); its S1 facts mirror the async carve-out fixture.
    let info_pos = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    assert!(
        info_pos > init_pos,
        "non-vacuous: info call after the queue"
    );
    let info_facts = SemanticCall {
        function: "C_GetSlotInfo".into(),
        session: SESSION,
        capture: op_capture(),
        ts_ns: 999,
        rv: CkRv::OK.0,
        authorized: true,
        unambiguous: true,
        attributable: true,
        ..SemanticCall::default()
    };
    guarded.observe(&joint_key, info_pos, info_facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "a proved-irrelevant info call never ends the Joint feed"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "the queued init stays staged for its seal"
    );

    // The init and the sign settle through their seals as usual.
    ingest_call(&mut guarded.scene, &init, init_pos);
    let seal = guarded.scene.seal().expect("init quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::ReplayedOne
    );
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    let observations = guarded.registry.joint_observations(21);
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(observations.reason, "none");
    let completed: u64 = observations
        .unknown_key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum();
    let proved: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum();
    assert_eq!(
        completed + proved,
        1,
        "the sign completes exactly once through the Joint path"
    );
}

/// Joint never stops as a whole at publication: a feed that fell
/// back or lost authority keeps its already-attributed and
/// S1-preserved rows under `partial`, with the unattributed calls
/// counted per named reason beside them. The healthy twin stays
/// populated with zero unattributed.
#[test]
fn key_operation_partial_publication_counts_unattributed() {
    let instance = RegistryInstanceId::from_raw(3);

    // Healthy twin: everything seals, nothing is unattributed.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    for call in sign_flow()[0..3].iter() {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut edge,
            &mut keyuse,
            &mut sink,
            call,
        );
    }
    let healthy = commit(31, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(healthy.status, ObsStatus::Populated);
    assert_eq!(healthy.reason, "none");
    assert!(
        healthy.unattributed.is_empty(),
        "a fully sealed flow attributes everything"
    );
    let healthy_json = object_observations_json(&healthy);
    // The label-less proved key rows under `unknown` metadata, which
    // stamps v7; v7 always carries `unattributed`, empty here.
    assert_eq!(healthy_json["version"], 7, "unknown metadata rows stamp v7");
    assert_eq!(
        healthy_json["unattributed"],
        serde_json::json!([]),
        "nothing unattributed while every count is zero"
    );

    // Proof-only fallback: replayed S1 rows stay visible as partial,
    // and the three replayed calls count as not attributed.
    let mut fall_scene = JointScene::new();
    let fall_bootstrap = fall_scene.bootstrap();
    let mut fall_staging = JointStaging::select_joint(Some(&fall_bootstrap));
    let mut fall_edge = EdgeSemantics::default();
    let mut fall_keyuse = KeyUseReducer::new();
    let mut fall_sink = Vec::new();
    for call in sign_flow()[0..3].iter() {
        prepare_call(&mut fall_scene, &mut fall_staging, call);
    }
    let failure = fall_scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &fall_bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = fall_staging.apply_algorithm_failure_for_test(
        &failure,
        &mut h3,
        &fall_scene.model,
        fall_scene.adapter.ledger_mut(),
        &mut fall_edge,
        &mut fall_keyuse,
        instance,
        &mut fall_sink,
        None,
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 3 }
    ));
    let fell = commit(
        32,
        &[&fall_staging],
        &fall_scene.model.project(),
        &fall_keyuse,
    );
    assert_eq!(
        fell.status,
        ObsStatus::Partial,
        "fallback keeps its rows visible instead of ending the section"
    );
    assert_eq!(fell.reason, "proof_refused_fallback");
    assert!(
        !fell.unknown_key_operations.is_empty(),
        "fallback preserves replayed S1"
    );
    assert_eq!(
        fell.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "proof_refused_fallback",
            count: 3,
        }],
        "the replayed calls count once as not attributed"
    );
    let fell_json = object_observations_json(&fell);
    // The replayed unknown rows carry their S1 mechanism ids, so the
    // fallback section rides v9 (unknown detail plus unattributed).
    assert_eq!(fell_json["version"], 9);
    assert_eq!(
        fell_json["unattributed"],
        serde_json::json!([{"reason": "proof_refused_fallback", "count": 3}])
    );

    // Real loss: the disposed call counts as record_lost; the
    // section is partial, never a whole-capture unavailability.
    let mut loss_scene = JointScene::new();
    let loss_bootstrap = loss_scene.bootstrap();
    let mut loss_staging = JointStaging::select_joint(Some(&loss_bootstrap));
    let mut loss_edge = EdgeSemantics::default();
    let mut loss_keyuse = KeyUseReducer::new();
    let mut loss_sink = Vec::new();
    prepare_call(
        &mut loss_scene,
        &mut loss_staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let loss_failure = loss_scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &loss_bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut loss_h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = loss_staging.apply_algorithm_failure_for_test(
        &loss_failure,
        &mut loss_h3,
        &loss_scene.model,
        loss_scene.adapter.ledger_mut(),
        &mut loss_edge,
        &mut loss_keyuse,
        instance,
        &mut loss_sink,
        None,
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    let lost = commit(
        33,
        &[&loss_staging],
        &loss_scene.model.project(),
        &loss_keyuse,
    );
    assert_eq!(lost.status, ObsStatus::Partial);
    assert_eq!(lost.reason, "authority_lost");
    assert_eq!(
        lost.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 1,
        }]
    );
}
