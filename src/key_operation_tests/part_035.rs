
/// The health window opens after exactly three clean passes: two
/// still refuse (the lethal live reseed landed ~2 s after its
/// abandon), the third re-arms. Three passes cover one full 6 s
/// wedge horizon at the documented ~2 s pass cadence, so a reseed
/// arms only after the session survives a whole no-progress horizon
/// without abandoning.
#[test]
fn key_operation_reseed_health_window_opens_after_three_clean_passes() {
    fn voided_scene() -> (GuardedScene, InstanceKey, RegistryInstanceId) {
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
        (guarded, joint_key, joint_id)
    }
    fn attempt_reseed(guarded: &mut GuardedScene, joint_key: &InstanceKey) {
        let bootstrap = guarded.scene.bootstrap();
        let fresh = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            1,
            bootstrap.closure_generation(),
        );
        assert!(
            guarded
                .registry
                .install_joint_receipt(joint_key.clone(), fresh)
        );
        guarded.registry.note_instance(AdmittedInstance::scripted(
            joint_key.clone(),
            guarded.caller,
        ));
        guarded.registry.publish();
    }
    // Two clean passes after the abandon: still unhealthy.
    let (mut guarded, joint_key, joint_id) = voided_scene();
    guarded.registry.reset_quantum_touched_feeds();
    let _ = guarded
        .registry
        .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
    guarded.registry.reset_quantum_touched_feeds();
    guarded.registry.reset_quantum_touched_feeds();
    attempt_reseed(&mut guarded, &joint_key);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "two clean passes still refuse the reseed"
    );
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_birth_reseed_session_unhealthy"),
        "the second-pass refusal names the unhealthy session"
    );
    // The third clean pass opens the window: the same fresh proof
    // reseeds.
    let (mut guarded, joint_key, joint_id) = voided_scene();
    guarded.registry.reset_quantum_touched_feeds();
    let _ = guarded
        .registry
        .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
    guarded.registry.reset_quantum_touched_feeds();
    guarded.registry.reset_quantum_touched_feeds();
    guarded.registry.reset_quantum_touched_feeds();
    attempt_reseed(&mut guarded, &joint_key);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "three clean passes re-arm the reseed"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
}

/// F6 re-scope (round 4, controller ruling): the unconditional retry
/// guarantee no longer covers reseeds (they wait out the unhealthy
/// window above); it covers non-reseed arms only. In one unhealthy
/// window, a voided feed's reseed refuses with the health gap while
/// a pristine feed's first birth still arms Joint: the gate never
/// wedges new tracking, only re-entry into unauditable sessions.
#[test]
fn key_operation_health_gate_bars_only_reseeds_pristine_arms_still_arm() {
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
    // A pristine second feed: registered, never Joint, never called.
    let pristine_key = guarded.key(2);
    let (_, pristine_id) = guarded.register(2);
    assert_eq!(
        guarded.registry.feed_mode_for_test(pristine_id),
        Some(FeedMode::S1Only)
    );
    // One stuck-session abandon bars the window for reseeds.
    guarded.registry.reset_quantum_touched_feeds();
    let _ = guarded
        .registry
        .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
    // The voided feed's reseed refuses in the window.
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), fresh)
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the reseed waits out the unhealthy window"
    );
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_birth_reseed_session_unhealthy"),
        "the refused reseed names the unhealthy session"
    );
    // The pristine feed's first birth arms in the same window.
    assert!(
        guarded
            .registry
            .install_joint_receipt(pristine_key.clone(), bootstrap)
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        pristine_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(pristine_id),
        Some(FeedMode::Joint),
        "a first-time arm never waits on session health"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
}

/// RED twin (registry seam of the stuck-bar recovery): a reseeded
/// feed that stuck-degrades is barred, and the Births-phase tick lifts
/// the bar once its cooldown is served in a healthy session — with no
/// void. An unhealthy window keeps it barred through the same ticks.
#[test]
fn key_operation_stuck_bar_lifts_on_served_cooldown_in_a_healthy_session() {
    for healthy in [true, false] {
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
        let _ = guarded.registry.deliver_joint_algorithm_failure_for_test(
            joint_id,
            &failure,
            &mut h3,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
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
                .install_joint_receipt(joint_key.clone(), fresh)
        );
        guarded.registry.note_instance(AdmittedInstance::scripted(
            joint_key.clone(),
            guarded.caller,
        ));
        guarded.registry.publish();
        assert_eq!(
            guarded.registry.feed_mode_for_test(joint_id),
            Some(FeedMode::Joint),
            "the voided feed reseeds"
        );
        for i in 0..u64::from(crate::semantics_key_use::RESEED_STUCK_DEGRADE_STREAK) {
            guarded
                .registry
                .note_reseeded_stuck_passes(&[joint_id], (i + 1) * 1_000_000_000);
        }
        assert_eq!(
            guarded.registry.feed_mode_for_test(joint_id),
            Some(FeedMode::S1Only),
            "four stuck passes degrade the reseed"
        );
        assert_eq!(
            guarded.registry.feed_stuck_barred_for_test(joint_id),
            Some(true)
        );
        if !healthy {
            // A stuck-session abandon opens the unhealthy window.
            guarded.registry.reset_quantum_touched_feeds();
            let _ = guarded
                .registry
                .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
        }
        for _ in 0..crate::semantics_key_use::RESEED_COOLDOWN_PASSES - 1 {
            guarded.registry.tick_reseed_cooldowns();
        }
        assert_eq!(
            guarded.registry.feed_stuck_barred_for_test(joint_id),
            Some(true),
            "the cooldown is not served yet"
        );
        guarded.registry.tick_reseed_cooldowns();
        assert_eq!(
            guarded.registry.feed_stuck_barred_for_test(joint_id),
            Some(!healthy),
            "healthy={healthy}: a served cooldown lifts the bar only in a healthy session"
        );
    }
}

/// The proven-stuck abandon trips the same health window: a reseed
/// right after a provenance-narrowed discard refuses with the health
/// gap. Both re-arm discard seams feed the one gate.
#[test]
fn key_operation_reseed_refuses_after_proven_stuck_abandon() {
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
    let (stuck, calls, feeds) = guarded
        .registry
        .discard_proven_stuck_staged(guarded.scene.adapter.ledger_mut(), &[joint_id]);
    assert!(
        stuck.is_empty() && calls == 0 && feeds == 0,
        "the voided feed holds nothing to discard"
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
            .install_joint_receipt(joint_key.clone(), fresh)
    );
    guarded.registry.note_instance(AdmittedInstance::scripted(
        joint_key.clone(),
        guarded.caller,
    ));
    guarded.registry.publish();
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the proven-stuck abandon bars the reseed"
    );
    assert!(
        guarded
            .registry
            .staged_gaps_for_test()
            .iter()
            .any(|gap| gap.reason == "joint_birth_reseed_session_unhealthy"),
        "the refused reseed names the unhealthy session"
    );
}

/// The early probes gate by state without installing: a voided
/// feed probes unhealthy right after a stuck-session abandon and
/// healthy without one; unregistered keys probe false for both
/// (nothing to reseed onto); a same-proof birth on an unbarred
/// voided feed probes unbarred (the F6 retry path stays open).
/// Barred-true and the pre-install wiring ride the heavy twins.
#[test]
fn key_operation_early_reseed_probes_gate_by_state() {
    use crate::discovery::caller_registry::instance_input::AdmittedInstanceCall;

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
    guarded.observe(&joint_key, position, facts.clone());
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
    let input = AdmittedInstanceCall::scripted(joint_key.clone(), guarded.caller, position, facts);
    assert!(
        !guarded.registry.joint_reselect_unhealthy(&input),
        "a voided feed probes healthy with no abandon behind it"
    );
    assert!(
        !guarded
            .registry
            .joint_reselect_stuck_barred(&input, &bootstrap.proof()),
        "a same-proof birth on an unbarred feed probes unbarred"
    );
    guarded.registry.reset_quantum_touched_feeds();
    let _ = guarded
        .registry
        .discard_quantum_touched_staged(guarded.scene.adapter.ledger_mut());
    assert!(
        guarded.registry.joint_reselect_unhealthy(&input),
        "the abandon trips the early unhealthy probe"
    );
    let (facts, position) =
        guarded.admit_shape(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
    let strange = AdmittedInstanceCall::scripted(guarded.key(9), guarded.caller, position, facts);
    assert!(
        !guarded.registry.joint_reselect_unhealthy(&strange),
        "an unregistered key probes healthy (nothing to reseed)"
    );
    assert!(
        !guarded
            .registry
            .joint_reselect_stuck_barred(&strange, &bootstrap.proof()),
        "an unregistered key probes unbarred (nothing to reseed)"
    );
}

/// A transiently failed fresh-evidence take is unknown, not
/// negative: its delivery retries with staging and Joint mode intact
/// (the next tick takes again) instead of falling the whole session
/// back.
#[test]
fn joint_failed_take_retries_with_staging_intact() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) = guarded.admit_shape(&ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    assert_eq!(guarded.registry.feed_staged_len_for_test(joint_id), Some(1));
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.take_failed = Some(crate::attach::BirthObservationRefusal::CurrentPartition);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert_eq!(outcome, FailureApplyOutcome::Retried);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "a retry keeps Joint mode"
    );
    assert_eq!(
        guarded.registry.feed_staged_len_for_test(joint_id),
        Some(1),
        "a retry keeps staging intact"
    );
}

/// A take that failed on a definitively stale retained witness is a
/// real ending, not an unknown: its delivery falls back promptly
/// (replaying the staged head through the fallback) instead of
/// retrying through the watchdog delay.
#[test]
fn joint_failed_take_falls_back_stale_witness() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    let (facts, position) = guarded.admit_shape(&ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, 0));
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint)
    );
    assert_eq!(guarded.registry.feed_staged_len_for_test(joint_id), Some(1));
    let mut failure = guarded.scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    failure.take_failed = Some(crate::attach::BirthObservationRefusal::RetainedWitnessMismatch);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert_eq!(
        outcome,
        FailureApplyOutcome::FellBack { replayed: 1 },
        "a stale witness falls back promptly"
    );
    assert_ne!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the fallback leaves Joint"
    );
    assert_eq!(
        guarded.registry.feed_staged_len_for_test(joint_id),
        Some(0),
        "the fallback replays the staged head"
    );
}

/// An exiting process's Joint rows fold with the rows kept: the
/// departed fold carries the shared key-use rows and the retained
/// projection into the observations instead of dropping them with
/// the feed.
#[test]
fn joint_exit_fold_keeps_joint_rows() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap)
    );
    let (_, joint_id) = guarded.register(1);
    for call in sign_flow().into_iter().take(3) {
        let (facts, position) = guarded.admit_shape(&call);
        guarded.observe(&joint_key, position, facts);
    }
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::BootstrapMismatch,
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
        matches!(outcome, FailureApplyOutcome::FellBack { replayed: 3 }),
        "the fallback rows the staged calls first"
    );
    let taken = guarded
        .registry
        .take_instance_for_fold(joint_id)
        .expect("the live instance folds");
    guarded.registry.fold_taken_instance(taken, 1_000_000);
    let observations = guarded.registry.joint_observations(1);
    assert!(
        observations
            .unknown_key_operations
            .iter()
            .any(|row| row.category == "sign" && row.completed == 1),
        "the folded feed's sign row is kept, got {:?}",
        observations.unknown_key_operations,
    );
}

/// v0.7.0 issue 3 (fallback twin): a clean resume clears the
/// `proof_refused_fallback` latch the same way — the replayed calls
/// stay counted, the section reads populated. JK-22: the pre-resume
/// fallback window stays disclosed as a counted gap with its reason.
#[test]
fn key_operation_clean_resume_clears_fallback_latch() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    for call in sign_flow()[0..3].iter() {
        prepare_call(&mut scene, &mut staging, call);
    }
    let failure = scene.adapter.scripted_failure(
        JournalGap::ResourceUnavailable,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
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
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 3 }
    ));
    assert!(staging.fell_back(), "the fallback latches");
    let fell = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (fell.status, fell.reason),
        (ObsStatus::Partial, "proof_refused_fallback"),
        "the fallback latches before any resume"
    );
    assert!(
        staging.resume_joint(),
        "a resumable fallback resumes at a clean point"
    );
    assert!(
        !staging.fell_back(),
        "the clean resume clears the fallback latch"
    );
    let resumed = commit(3, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (resumed.status, resumed.reason),
        (ObsStatus::Populated, "none"),
        "resumed tracking reads populated, not refused"
    );
    assert_eq!(
        resumed.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "proof_refused_fallback",
            count: 3,
        }],
        "the closed segment's replay stays counted: {:?}",
        resumed.unattributed
    );
}

/// v0.7.0 issue 3 (baseline lifecycle): disposed history latches
/// while the feed stays Joint; a clean resume baselines it away;
/// disposing again latches again. The counter itself never resets —
/// every disposal stays counted.
#[test]
fn key_operation_resume_baselines_disposed_history() {
    use crate::semantics_key_use::FeedMode;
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
    assert_eq!(
        staging.dispose_below_barrier(None, Some(scene.adapter.ledger_mut())),
        1
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
    assert_eq!(staging.history_disposed(), 1);
    let disposed = commit(3, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (disposed.status, disposed.reason),
        (ObsStatus::Partial, "authority_lost"),
        "disposed history latches while the feed stays Joint"
    );
    // Close the segment with real loss, then resume: the latch
    // clears while both disposals stay counted.
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let failure = scene.adapter.scripted_failure(
        JournalGap::H3Loss,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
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
    assert_eq!(staging.history_disposed(), 2);
    assert!(staging.resume_joint());
    let resumed = commit(4, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (resumed.status, resumed.reason),
        (ObsStatus::Populated, "none"),
        "the clean resume clears the latch"
    );
    assert_eq!(
        resumed.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 2,
        }],
        "both disposals stay counted: {:?}",
        resumed.unattributed
    );
    // Disposing again latches again: the resume baselined, it did
    // not blind future loss.
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    assert_eq!(
        staging.dispose_below_barrier(None, Some(scene.adapter.ledger_mut())),
        1
    );
    assert_eq!(staging.history_disposed(), 3);
    let relost = commit(5, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (relost.status, relost.reason),
        (ObsStatus::Partial, "authority_lost"),
        "disposing again after a resume latches again"
    );
}
