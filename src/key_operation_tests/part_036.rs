
/// Conservation across every staging-derived reason (round 3):
/// sealed, fallback-replayed, degraded-window (both endings),
/// history-disposed, pre-attach, unmodelled and watchdog counts
/// partition the hand-constructed observed total exactly once.
/// The registry-derived `foreign_or_unproven_caller` reason is
/// covered by the registry conservation twin above.
#[test]
fn key_operation_unattributed_conservation_across_all_staging_reasons() {
    let instance = RegistryInstanceId::from_raw(3);
    let _ = instance;

    // A: three calls sealed and replayed (attributed).
    let mut scene_a = JointScene::new();
    let bootstrap_a = scene_a.bootstrap();
    let mut staging_a = JointStaging::select_joint(Some(&bootstrap_a));
    let mut edge_a = EdgeSemantics::default();
    let mut keyuse_a = KeyUseReducer::new();
    let mut sink_a = Vec::new();
    for call in sign_flow()[0..3].iter() {
        drive_quantum(
            &mut scene_a,
            &mut staging_a,
            &mut edge_a,
            &mut keyuse_a,
            &mut sink_a,
            call,
        );
    }

    // B: three staged calls replayed by a proof-only fallback,
    // then two modeled directs in the degraded window.
    let mut scene_b = JointScene::new();
    let bootstrap_b = scene_b.bootstrap();
    let mut staging_b = JointStaging::select_joint(Some(&bootstrap_b));
    let mut edge_b = EdgeSemantics::default();
    let mut keyuse_b = KeyUseReducer::new();
    let mut sink_b = Vec::new();
    for call in sign_flow()[0..3].iter() {
        prepare_call(&mut scene_b, &mut staging_b, call);
    }
    let failure_b = scene_b.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &bootstrap_b,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3_b = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome_b, _) = staging_b.apply_algorithm_failure_for_test(
        &failure_b,
        &mut h3_b,
        &scene_b.model,
        scene_b.adapter.ledger_mut(),
        &mut edge_b,
        &mut keyuse_b,
        RegistryInstanceId::from_raw(3),
        &mut sink_b,
        None,
    );
    assert!(matches!(
        outcome_b,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 3 }
    ));
    staging_b.note_direct_reduction("C_Sign");
    staging_b.note_direct_reduction("C_Sign");
    staging_b.note_direct_reduction("C_GetSlotInfo");

    // C: one staged call disposed by real loss, then one modeled
    // direct in the degraded window.
    let mut scene_c = JointScene::new();
    let bootstrap_c = scene_c.bootstrap();
    let mut staging_c = JointStaging::select_joint(Some(&bootstrap_c));
    let mut edge_c = EdgeSemantics::default();
    let mut keyuse_c = KeyUseReducer::new();
    let mut sink_c = Vec::new();
    prepare_call(
        &mut scene_c,
        &mut staging_c,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let failure_c = scene_c.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap_c,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3_c = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome_c, _) = staging_c.apply_algorithm_failure_for_test(
        &failure_c,
        &mut h3_c,
        &scene_c.model,
        scene_c.adapter.ledger_mut(),
        &mut edge_c,
        &mut keyuse_c,
        RegistryInstanceId::from_raw(3),
        &mut sink_c,
        None,
    );
    assert!(matches!(
        outcome_c,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    staging_c.note_direct_reduction("C_Sign");
    staging_c.note_direct_reduction("C_GetTokenInfo");

    // D: a feed without a witnessed birth: two key operations
    // count started-before-attach; an info call counts nothing.
    let mut staging_d = JointStaging::select_s1_only();
    staging_d.note_direct_reduction("C_SignInit");
    staging_d.note_direct_reduction("C_Sign");
    staging_d.note_direct_reduction("C_GetMechanismInfo");

    // E: one affecting unsealable call, counted unmodelled.
    let mut scene_e = JointScene::new();
    let bootstrap_e = scene_e.bootstrap();
    let mut staging_e = JointStaging::select_joint(Some(&bootstrap_e));
    let unsealable = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    let origin_e = EffectOrigin::from(&unsealable);
    assert_eq!(
        staging_e.stage(unsealable, origin_e, 1, scene_e.adapter.ledger_mut()),
        Err(crate::semantics_key_use::StagingRefusal::Unsealable)
    );

    // F: two staged calls left unsealed across a watchdog trip.
    let mut scene_f = JointScene::new();
    let bootstrap_f = scene_f.bootstrap();
    let mut staging_f = JointStaging::select_joint(Some(&bootstrap_f));
    for call in sign_flow()[1..3].iter() {
        prepare_call(&mut scene_f, &mut staging_f, call);
    }
    staging_f.note_watchdog_trip();

    let stagings: [&JointStaging; 6] = [
        &staging_a, &staging_b, &staging_c, &staging_d, &staging_e, &staging_f,
    ];
    // Per-feed partition, from the retained counters themselves:
    // sealed replay (attributed) + every unattributed bucket +
    // staged calls no reason claims must equal the observed total.
    let mut attributed = 0u64;
    let mut counter_unattributed = 0u64;
    let mut unclaimed_staged = 0u64;
    for staging in stagings.iter() {
        let sealed = staging
            .reduced()
            .saturating_sub(staging.fallback_replayed());
        attributed += sealed;
        counter_unattributed += staging.pre_attach_direct()
            + staging.history_disposed()
            + staging.degraded_loss_direct()
            + staging.watchdog_unsealed()
            + staging.unsealable_direct()
            + staging.fallback_replayed()
            + staging.degraded_fallback_direct();
        unclaimed_staged +=
            (staging.staged_len() as u64).saturating_sub(staging.watchdog_unsealed());
    }
    assert_eq!(unclaimed_staged, 0, "no staged call is left uncounted");
    // Hand-constructed observed key calls: A3 + B(3+2) + C(1+1)
    // + D2 + E1 + F2 = 15.
    assert_eq!(attributed, 3, "only the sealed calls attribute");
    assert_eq!(counter_unattributed, 12);
    assert_eq!(
        attributed + counter_unattributed,
        15,
        "conservation across all staging reasons"
    );

    let observations = commit(72, &stagings, &scene_a.model.project(), &keyuse_a);
    assert_eq!(
        observations.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "started_before_attach",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "record_lost",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "watchdog_no_progress",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 1,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 5,
            },
        ],
        "publication sums match the retained counters: {:?}",
        observations.unattributed
    );
    let published_total: u64 = observations.unattributed.iter().map(|row| row.count).sum();
    assert_eq!(attributed + published_total, 15);
}

/// Damage stays local and attribution resumes: after an ordered
/// fallback ends a feed's Joint segment, the next operation init
/// is a clean point — the feed stages again, its seals replay, and
/// later signs attribute exactly. The fallback segment stays
/// counted as not attributed; nothing is re-attributed by guess.
#[test]
fn key_operation_joint_resumes_at_next_clean_point() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    // One exact Joint sign.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    // An affecting unsealable completion behind a queued call
    // forces the ordered fallback: this segment ends.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    let mut complete = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        target_function: crate::kinds::function_id("C_SignInit").unwrap(),
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    complete.rv = CkRv::OK.0;
    complete.authorized = true;
    complete.unambiguous = true;
    complete.attributable = true;
    let complete_pos = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    guarded.observe(&joint_key, complete_pos, complete);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the fallback ends only the current segment"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);

    // The next init is a clean point: staging and seals resume.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne,
        "the clean point re-enters Joint instead of reducing direct forever"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    let observations = guarded.registry.joint_observations(41);
    // v0.7.0 issue 3: the clean resume clears the latch — the
    // section reads populated while the fallback segment stays
    // counted below.
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(observations.reason, "none");
    let completed: u64 = observations
        .unknown_key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum::<u64>()
        + observations
            .key_operations
            .iter()
            .filter(|row| row.category == "sign")
            .map(|row| row.completed)
            .sum::<u64>();
    assert_eq!(completed, 2, "both exact signs complete once");
    assert_eq!(
        observations.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 1,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 1,
            },
        ],
        "one replayed call under the segment reason beside its \
         unsealable trigger: {:?}",
        observations.unattributed
    );
}

/// F1 (round 3): calls reduced direct in the degraded window —
/// after a fallback ended the segment, before the next clean point —
/// are counted under that segment's reason, never nowhere. Proved-
/// irrelevant info calls in the same window count nothing (F4).
/// The clean point then resumes exact attribution.
#[test]
fn key_operation_degraded_window_calls_count_under_fallback_reason() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    // One exact Joint sign.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    // An affecting unsealable completion behind a queued call
    // forces the ordered fallback: this segment ends.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    let mut complete = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        target_function: crate::kinds::function_id("C_SignInit").unwrap(),
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    complete.rv = CkRv::OK.0;
    complete.authorized = true;
    complete.unambiguous = true;
    complete.attributable = true;
    let complete_pos = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    guarded.observe(&joint_key, complete_pos, complete);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the fallback ends only the current segment"
    );

    // Degraded window: two modeled calls reduce direct. They are
    // not attributed, so they must count under the ended segment's
    // reason. Four proved-irrelevant calls in the same window are
    // not key operations and must count nowhere.
    guarded.drive_s1only(&joint_key, &sign);
    guarded.drive_s1only(&joint_key, &sign);
    for name in [
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_GetMechanismInfo",
        "C_GetSessionInfo",
    ] {
        guarded.drive_info_direct(&joint_key, name);
    }

    // The next init is a clean point: attribution resumes exactly.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    let observations = guarded.registry.joint_observations(61);
    // v0.7.0 issue 3: the clean resume clears the latch — the
    // section reads populated while the window calls stay counted
    // under the closed segment's reason below.
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(observations.reason, "none");
    assert_eq!(
        observations.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 1,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 3,
            },
        ],
        "one replayed + two degraded-window calls under the segment reason; \
         the info calls count nowhere: {:?}",
        observations.unattributed
    );
    let proved: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .map(|row| row.completed)
        .sum();
    assert_eq!(proved, 2, "both clean-segment signs attribute exactly");
}

/// F1 (round 3), loss arm: direct calls in the degraded window
/// after real loss count as `record_lost` beside the disposed
/// staged call; info calls count nothing; the clean point resumes.
#[test]
fn key_operation_degraded_window_calls_count_under_loss_reason() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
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

    // Stage one more init, then real loss ends the segment.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
        ),
        "the staged call disposes as history: {outcome:?}"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only)
    );

    // Degraded window: two modeled directs count as record_lost;
    // proved-irrelevant calls count nothing.
    guarded.drive_s1only(&joint_key, &sign);
    guarded.drive_s1only(&joint_key, &sign);
    for name in ["C_GetSlotInfo", "C_GetTokenInfo"] {
        guarded.drive_info_direct(&joint_key, name);
    }

    // Clean point: exact attribution resumes.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    let observations = guarded.registry.joint_observations(62);
    // v0.7.0 issue 3: the clean resume clears the latch — the
    // section reads populated while the loss stays counted below.
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(observations.reason, "none");
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 3,
        }],
        "one disposed + two degraded-window calls; info calls nowhere: {:?}",
        observations.unattributed
    );
    let proved: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .map(|row| row.completed)
        .sum();
    assert_eq!(proved, 2, "both clean-segment signs attribute exactly");
}

/// v0.7.0 issue 3 (second cycle): the fallback latch re-latches.
/// A clean resume clears `fell_back`; a second ordered fallback
/// sets it again with its window again a counted gap; a second
/// clean resume clears it again. The retained counters accumulate
/// across both closed segments.
#[test]
fn key_operation_second_fallback_relatches_after_clean_resume() {
    fn force_ordered_fallback(guarded: &mut GuardedScene, key: &InstanceKey) {
        let mut complete = SemanticCall {
            function: "C_AsyncComplete".into(),
            session: SESSION,
            target_function: crate::kinds::function_id("C_SignInit").unwrap(),
            capture: op_capture(),
            ts_ns: 999,
            ..SemanticCall::default()
        };
        complete.rv = CkRv::OK.0;
        complete.authorized = true;
        complete.unambiguous = true;
        complete.attributable = true;
        let complete_pos = guarded
            .scene
            .fixture
            .admit_function("C_SignInit")
            .h0_ordinal();
        guarded.observe(key, complete_pos, complete);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    }

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    // One exact Joint sign.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    // First ordered fallback: one staged init behind an affecting
    // unsealable completion ends the segment.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    force_ordered_fallback(&mut guarded, &joint_key);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the fallback ends only the current segment"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);

    // The next init is a clean point: the latch clears.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    let resumed = guarded.registry.joint_observations(71);
    assert_eq!(resumed.status, ObsStatus::Populated);
    assert_eq!(resumed.reason, "none");
    assert_eq!(
        resumed.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 1,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 1,
            },
        ],
        "the first resume clears the latch; its segment stays counted: {:?}",
        resumed.unattributed
    );

    // Second ordered fallback on the resumed feed: the latch sets
    // again, and the second window is again a counted gap.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(guarded.scene.adapter.ledger().staged(), 1);
    force_ordered_fallback(&mut guarded, &joint_key);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the second fallback ends only the current segment"
    );
    let refell = guarded.registry.joint_observations(72);
    assert_eq!(
        (refell.status, refell.reason),
        (ObsStatus::Partial, "proof_refused_fallback"),
        "the second fallback re-latches before any resume"
    );
    assert_eq!(
        refell.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 2,
            },
        ],
        "both fallback windows stay counted: {:?}",
        refell.unattributed
    );

    // The next init is a clean point again: the latch clears again
    // while both closed segments stay counted beside it.
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    let resumed = guarded.registry.joint_observations(73);
    assert_eq!(resumed.status, ObsStatus::Populated);
    assert_eq!(resumed.reason, "none");
    assert_eq!(
        resumed.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "unmodelled_call_shape",
                count: 2,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 2,
            },
        ],
        "the second resume clears the latch; both segments stay counted: {:?}",
        resumed.unattributed
    );
}

/// F4 (round 3): `started_before_attach` counts key operations
/// only. Proved-irrelevant info/session-state calls on a feed
/// registered without a witnessed birth are not key operations
/// and never inflate the count. Pins all three brief-named info
/// calls plus one non-info table entry, so the carve-out is the
/// frozen table, not a name list.
#[test]
fn key_operation_started_before_attach_excludes_proved_irrelevant_calls() {
    let mut guarded = GuardedScene::new();
    let (late_key, _) = guarded.register(1);
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(2);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(2);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    guarded.drive_s1only(&late_key, &init);
    guarded.drive_s1only(&late_key, &sign);
    for name in [
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_GetMechanismInfo",
        "C_GetSessionInfo",
    ] {
        guarded.drive_info_direct(&late_key, name);
    }
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );

    let observations = guarded.registry.joint_observations(63);
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "started_before_attach",
            count: 2,
        }],
        "only the two key operations count; the four proved-irrelevant \
         calls count nowhere: {:?}",
        observations.unattributed
    );
}

/// Conservation (round 3): in one capture, every observed key
/// call is either attributed through a seal or counted in exactly
/// one named unattributed reason. The totals are constructed by
/// hand from the driven calls; proved-irrelevant calls are not
/// key operations and enter neither side.
#[test]
fn key_operation_conservation_attributed_plus_unattributed_equals_observed() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (late_key, _) = guarded.register(2);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());

    // Joint, segment 1: init + sign sealed (2 attributed calls).
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    // Fallback: one staged init replays (proof_refused_fallback),
    // its unsealable trigger counts unmodelled_call_shape.
    let (facts, position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut complete = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        target_function: crate::kinds::function_id("C_SignInit").unwrap(),
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    complete.rv = CkRv::OK.0;
    complete.authorized = true;
    complete.unambiguous = true;
    complete.attributable = true;
    let complete_pos = guarded
        .scene
        .fixture
        .admit_function("C_SignInit")
        .h0_ordinal();
    guarded.observe(&joint_key, complete_pos, complete);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    // Degraded window: two modeled directs (proof_refused_fallback).
    guarded.drive_s1only(&joint_key, &sign);
    guarded.drive_s1only(&joint_key, &sign);
    // Joint, segment 2: init + sign sealed (2 more attributed).
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    // Late instance: init + sign (started_before_attach); three
    // proved-irrelevant calls enter neither side of the equation.
    guarded.drive_s1only(&late_key, &init);
    guarded.drive_s1only(&late_key, &sign);
    for name in ["C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismInfo"] {
        guarded.drive_info_direct(&late_key, name);
    }
    // One foreign call, refused before application.
    let (facts, position) = guarded.admit_shape(&sign);
    guarded
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            joint_key.clone(),
            CallerId(99),
            position,
            facts,
        ));
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());

    let observations = guarded.registry.joint_observations(64);
    let unattributed_total: u64 = observations.unattributed.iter().map(|row| row.count).sum();
    // Hand-constructed: attributed sealed calls = 4 (two inits +
    // two signs across the two clean segments).
    let attributed_calls = 4u64;
    // Hand-constructed observed key calls: 4 attributed + 1
    // replayed + 1 unmodelled trigger + 2 degraded + 2 pre-attach
    // + 1 foreign = 11.
    let observed_key_calls = 11u64;
    assert_eq!(
        unattributed_total, 7,
        "every unattributed call in exactly one reason: {:?}",
        observations.unattributed
    );
    assert_eq!(
        attributed_calls + unattributed_total,
        observed_key_calls,
        "conservation: attributed + unattributed = observed"
    );
    let proved_signs: u64 = observations
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .map(|row| row.completed)
        .sum();
    assert_eq!(proved_signs, 2, "the two clean signs attribute once each");
}
