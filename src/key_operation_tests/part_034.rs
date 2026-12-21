
/// Reseed refusals: a fresh receipt naming another incarnation, a cut
/// below the fence, a tripped watchdog, an already-Joint feed, a
/// never-Joint feed, or staged remainder all refuse. The old receipt
/// stays, the mode stays, and no wrong-key row can follow.
#[test]
fn key_operation_reseed_refuses_wrong_receipts_and_states() {
    // A degraded below-fence feed to reseed from.
    fn degraded() -> (JointScene, BootstrapReceipt, JointStaging) {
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
            JournalGap::H3Loss,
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
        assert!(matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
        ));
        assert_eq!(staging.mode(), FeedMode::S1Only);
        (scene, bootstrap, staging)
    }
    // Another incarnation's receipt never reseeds this feed.
    {
        let (scene, bootstrap, mut staging) = degraded();
        let other = JointScene::new();
        assert_ne!(
            scene.proof, other.proof,
            "the twin scenes prove distinct incarnations"
        );
        let wrong = BootstrapReceipt::scripted(
            other.proof,
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&wrong),
            "another incarnation never reseeds this feed"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
        assert_eq!(staging.selected_receipt(), Some(&bootstrap));
    }
    // A cut below the fence would certify voided history.
    {
        let (_, bootstrap, mut staging) = degraded();
        let below = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            0,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&below),
            "a below-fence cut never reseeds"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
    }
    // A cut above the old cut but below the fence refuses on the fence
    // alone: cut 1 over old cut 0 already passes the progress check, so
    // only the recorded fence (2) decides.
    {
        let (_, bootstrap, mut staging) = degraded();
        staging.record_fence_for_test(Some(2));
        let fenced = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&fenced),
            "a below-fence cut never reseeds"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
    }
    // A tripped watchdog never reseeds.
    {
        let (_, bootstrap, mut staging) = degraded();
        assert!(staging.note_watchdog_trip() || staging.watchdog_tripped());
        let fresh = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&fresh),
            "a tripped feed never reseeds"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
    }
    // An already-Joint feed needs no reseed.
    {
        let scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let fresh = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&fresh),
            "an already-Joint feed never reseeds"
        );
        assert_eq!(staging.mode(), FeedMode::Joint);
        assert_eq!(staging.selected_receipt(), Some(&bootstrap));
    }
    // A never-Joint feed upgrades, it never reseeds.
    {
        let scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_s1_only();
        assert!(
            !staging.reselect_joint(&bootstrap),
            "a never-Joint feed never reseeds"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
        assert_eq!(staging.selected_receipt(), None);
    }
    // Staged remainder blocks a reseed on its own arm: a degraded
    // S1Only feed holding its receipt with a clean watchdog refuses a
    // fresh at-fence receipt naming its own incarnation, with only the
    // drained-staging gate deciding. Production never stages onto
    // S1Only, so the remainder is staged under a posed Joint mode
    // and the S1Only mode is posed back before the attempt.
    {
        let (mut scene, bootstrap, mut staging) = degraded();
        assert_eq!(staging.mode(), FeedMode::S1Only);
        assert_eq!(staging.staged_len(), 0);
        staging.pose_mode_for_test(FeedMode::Joint);
        prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        );
        staging.pose_mode_for_test(FeedMode::S1Only);
        assert_eq!(staging.staged_len(), 1);
        let fresh = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            !staging.reselect_joint(&fresh),
            "staged remainder blocks a reseed"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
        assert_eq!(staging.selected_receipt(), Some(&bootstrap));
    }
}

/// A second birth for the same instance after a fenced void reseeds its
/// feed: the H3 loss ends the Joint segment below the fence, then a fresh
/// attach receipt at the fence (same incarnation, strictly newer cut)
/// reselects Joint with the closed loss still counted. Later calls track.
#[test]
fn key_operation_second_birth_after_fenced_void_reseeds_feed() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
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
        "the void ends the feed degraded: {outcome:?}"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only)
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), fresh),
        "a second birth installs for the voided instance"
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the fresh receipt at the fence reseeds Joint"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
}

/// A second birth onto a tainted fallback never reseeds: the voided
/// feed keeps S1Only with its fallback counted, and the refused birth
/// names the proof-destroyed segment instead of the receipt.
#[test]
fn key_operation_second_birth_after_tainted_fallback_names_unresumable() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::DomainTainted,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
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
            crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "the taint ends the feed fallen back: {outcome:?}"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only)
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), fresh),
        "a second birth installs for the voided instance"
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the same proof never reseeds a tainted segment"
    );
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_birth_segment_unresumable"),
        "the refused birth names the unresumable segment"
    );
}

/// Four consecutive stuck passes degrade a reseeded feed through the
/// registry path: S1Only, `joint_feeds` back to 0, and one counted
/// `joint_reentry_stuck_degraded` gap naming the caller.
#[test]
fn key_operation_reseeded_feed_stuck_four_passes_names_degraded() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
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
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
        ),
        "the void ends the feed degraded: {outcome:?}"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), fresh),
        "a second birth installs for the voided instance"
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the fresh receipt reseeds Joint"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
    for (i, ns) in [0u64, 1_000_000_000, 2_000_000_000].into_iter().enumerate() {
        guarded.registry.note_reseeded_stuck_passes(&[joint_id], ns);
        assert_eq!(
            guarded.registry.feed_mode_for_test(joint_id),
            Some(FeedMode::Joint),
            "streak {} keeps Joint",
            i + 1
        );
    }
    guarded
        .registry
        .note_reseeded_stuck_passes(&[joint_id], 3_000_000_000);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the fourth consecutive stuck pass degrades"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_reentry_stuck_degraded"),
        "the degrade names the stuck reseed"
    );
}

/// A second birth naming another incarnation never reseeds: the voided
/// feed keeps its old receipt, stays S1Only with its loss counted, and
/// no wrong-key row can follow.
#[test]
fn key_operation_second_birth_with_wrong_incarnation_never_reseeds() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    let other = JointScene::new();
    assert_ne!(
        guarded.scene.proof, other.proof,
        "the twin scenes prove distinct incarnations"
    );
    let wrong = BootstrapReceipt::scripted(
        other.proof,
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), wrong)
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "another incarnation never reseeds this feed"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);
}

/// A fenced void ending a Joint feed queues its image for a reseed
/// birth; an unfenced fallback ending the feed queues nothing (its
/// clean-point resume still works), and a second void on the already
/// S1Only feed queues nothing more. Only endings re-arm.
#[test]
fn key_operation_fenced_void_ending_feed_queues_reseed_once() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    let queued = guarded.registry.drain_joint_reseed_queue();
    assert_eq!(queued.len(), 1, "one ending queues one reseed");
    assert_eq!(
        (queued[0].task_cookie, queued[0].exec_id),
        (101, 1),
        "the queued image is the voided feed's"
    );
    // A second void on the already-S1Only feed queues nothing more.
    let mut again = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    again.fence = Some(2);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let _ = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &again,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert!(
        guarded.registry.drain_joint_reseed_queue().is_empty(),
        "a non-ending void queues nothing"
    );
    // An unfenced fallback ending a Joint feed queues nothing: its
    // clean-point resume (no fence) still works without a new birth.
    let mut fresh = GuardedScene::new();
    let bootstrap = fresh.scene.bootstrap();
    let joint_key = fresh.key(1);
    assert!(
        fresh
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = fresh.register(1);
    let (facts, position) =
        fresh.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    fresh.observe(&joint_key, position, facts);
    fresh
        .registry
        .publish_with_ledger(fresh.scene.adapter.ledger_mut());
    let failure = fresh.scene.adapter.scripted_failure(
        JournalGap::ResourceUnavailable,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    assert!(failure.fence.is_none());
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = fresh.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &fresh.scene.model,
        fresh.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    assert!(
        fresh.registry.drain_joint_reseed_queue().is_empty(),
        "an unfenced ending queues nothing"
    );
}

/// An unfenced take-failure fallback queues one bounded reseed for
/// its image: the birth is dead (`BootstrapMismatch` never
/// resumes), so only a fresh birth can attribute again.
#[test]
fn key_operation_take_failure_fallback_queues_bounded_reseed() {
    let mut fresh = GuardedScene::new();
    let bootstrap = fresh.scene.bootstrap();
    let joint_key = fresh.key(1);
    assert!(
        fresh
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = fresh.register(1);
    let (facts, position) =
        fresh.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    fresh.observe(&joint_key, position, facts);
    fresh
        .registry
        .publish_with_ledger(fresh.scene.adapter.ledger_mut());
    let mut failure = fresh.scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    assert!(failure.fence.is_none());
    failure.take_failed = Some(crate::attach::BirthObservationRefusal::WitnessStale);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = fresh.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &fresh.scene.model,
        fresh.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    let queued = fresh.registry.drain_joint_reseed_queue();
    assert_eq!(queued.len(), 1, "one take-fallback queues one reseed");
    assert_eq!(
        (queued[0].task_cookie, queued[0].exec_id),
        (101, 1),
        "the queued image is the fallen-back feed's"
    );
}

/// Take-failure reseeds are bounded per image: the first three
/// endings queue, the fourth stays terminal, so persistently
/// failing truth never loops fallback-reseed forever. Endings
/// without a take failure, and fenced endings (the void arm owns
/// those), never spend the budget.
#[test]
fn key_operation_take_reseed_bound_per_image() {
    let mut fresh = GuardedScene::new();
    let bootstrap = fresh.scene.bootstrap();
    let joint_key = fresh.key(1);
    assert!(
        fresh
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = fresh.register(1);
    let (facts, position) =
        fresh.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    fresh.observe(&joint_key, position, facts);
    fresh
        .registry
        .publish_with_ledger(fresh.scene.adapter.ledger_mut());
    // End the feed once through the real delivery so eligibility
    // is honest, then exercise the bound directly.
    let mut failure = fresh.scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.take_failed = Some(crate::attach::BirthObservationRefusal::WitnessStale);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = fresh.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &fresh.scene.model,
        fresh.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    let queued = fresh.registry.drain_joint_reseed_queue();
    assert_eq!(queued.len(), 1, "the delivery queues the first reseed");
    let image = queued[0];
    let take_failed = Some(crate::attach::BirthObservationRefusal::WitnessStale);
    assert!(
        !fresh
            .registry
            .maybe_queue_take_reseed(&joint_key, image, None, false),
        "an ending without a take failure queues nothing"
    );
    assert!(
        !fresh
            .registry
            .maybe_queue_take_reseed(&joint_key, image, take_failed, true),
        "a fenced ending uses the void arm, not the budget"
    );
    assert!(
        fresh
            .registry
            .maybe_queue_take_reseed(&joint_key, image, take_failed, false),
        "the second ending queues"
    );
    assert!(
        fresh
            .registry
            .maybe_queue_take_reseed(&joint_key, image, take_failed, false),
        "the third ending queues"
    );
    assert!(
        !fresh
            .registry
            .maybe_queue_take_reseed(&joint_key, image, take_failed, false),
        "the fourth ending stays terminal"
    );
    assert_eq!(
        fresh.registry.drain_joint_reseed_queue().len(),
        2,
        "only the second and third endings queued"
    );
}

/// A reseed that would arm into a stuck/unauditable session stays
/// S1Only with a named gap instead of re-arming the stuck session
/// (seen live in verify5m3: a fresh-proof reseed 2.3 s after a
/// stuck-session abandon staged 79 + 294 calls into the stuck
/// audits, and the lane stopped at Staging WrongPhase in the same
/// quantum as the seal-time doom that ended the reseeded segment).
/// The trip fires even when the abandon discards nothing (the live
/// abandon that preceded the lethal reseed discarded 0 staged calls
/// from 0 feeds): the re-arm itself is the stuckness evidence.
/// The next fresh proof retries once the session proves healthy.
#[test]
fn key_operation_reseed_into_unhealthy_session_stays_s1only_with_named_gap() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.fence = Some(1);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
    ));
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only)
    );
    // The stuck-session abandon trips the health gate even with
    // nothing staged to discard (the live idx-11 shape).
    guarded.registry.reset_quantum_touched_feeds();
    let (stuck, calls, feeds) = guarded
        .registry
        .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
    assert!(
        stuck.is_empty() && calls == 0 && feeds == 0,
        "the posed abandon discards nothing, like the live one"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), fresh),
        "the install stages; the reseed arm itself refuses"
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the unhealthy session keeps S1Only"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0);
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_birth_reseed_session_unhealthy"),
        "the refused reseed names the unhealthy session"
    );
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .all(|gap| gap.reason != crate::inventory_present::JOINT_REENTRY_COMPLETED_REASON),
        "no recovery is claimed while the session is unhealthy"
    );
}
