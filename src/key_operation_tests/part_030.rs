
/// A pending key lost to H3 with nothing staged still degrades to a
/// named per-key gap instead of voiding the whole view. Twin for the
/// stub-provider live repro (147/147 joined, void_audit=1 H3Loss,
/// keys_pending=1, r4 zeros, v1 unavailable 0 rows): staged empty
/// (refused calls never stage), one per-key model gap, no rows.
#[test]
fn key_operation_pending_key_h3_loss_degrades_view_per_key() {
    let instance = RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Staged empty: the refused calls never staged, like the live
    // stub repro where slot refusals shed H3 before any Joint stage.
    assert_eq!(staging.staged_len(), 0, "nothing staged before the loss");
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
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 0 }
        ),
        "empty staging degrades with zero disposed, not a retry"
    );
    assert!(staging.degraded_loss(), "real loss latches degraded loss");
    // The seal's per-key gap for the pending key: one registered
    // domain voided as lost history, no sessions or objects.
    let mut gapped = crate::semantics_objects::ObjectSemantics::new();
    let domain = crate::semantics_objects::ObjectDomain::reference(1, 1, 1, 1, 1);
    gapped.register_domain(domain).expect("domain registers");
    let mut ledger = crate::semantics_objects::journal::StagingLedger::new();
    gapped.outcome_lost(
        crate::semantics_objects::LostOutcome::Voided(
            domain,
            crate::semantics_objects::RefCut::reference(6),
        ),
        &mut ledger,
    );
    let projected = gapped.project();
    assert!(
        projected.gap(crate::semantics_objects::ObjectGap::OutcomeLost) >= 1,
        "the per-key loss lands as a named model gap"
    );
    assert!(
        projected.sessions.is_empty() && projected.objects.is_empty(),
        "no sessions or objects, like the live r4 zeros"
    );
    let degraded = commit(34, &[&staging], &projected, &keyuse);
    assert_eq!(
        degraded.status,
        ObsStatus::Partial,
        "one pending key's loss degrades the view, never voids it to unavailable"
    );
    assert_eq!(degraded.reason, "authority_lost");
    assert!(
        degraded.gaps.iter().any(|gap| gap.reason == "outcome_lost"),
        "the view carries the named per-key gap: {:?}",
        degraded.gaps
    );
}

/// F2 (round 3): staged calls left unsealed when the no-progress
/// watchdog trips count once as `watchdog_no_progress` at
/// publication — they are enumerable in the staging at the trip.
/// The trip note is idempotent: a second note never recounts.
#[test]
fn key_operation_watchdog_unsealed_staged_calls_count() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let keyuse = KeyUseReducer::new();
    // Two modeled calls stage; no seal ever settles them.
    for call in sign_flow()[1..3].iter() {
        prepare_call(&mut scene, &mut staging, call);
    }
    assert_eq!(staging.staged_len(), 2, "both calls stay staged");

    staging.note_watchdog_trip();
    staging.note_watchdog_trip();
    assert_eq!(
        staging.watchdog_unsealed(),
        2,
        "the trip snapshots the staged calls exactly once"
    );
    let observations = commit(71, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "watchdog_no_progress",
            count: 2,
        }],
        "unsealed staged calls count under the watchdog reason: {:?}",
        observations.unattributed
    );
    // Conservation for this feed: 2 observed key calls, 0
    // attributed, 2 unattributed.
    assert_eq!(staging.reduced(), 0, "nothing replayed or attributed");
}

/// Watchdog conservation: after the trip the staged calls leave
/// exactly once (as `watchdog_no_progress`) and nothing can count
/// them again — a later seal attributes nothing, a later loss
/// disposes nothing, and a later call can no longer stage but
/// counts once under the watchdog reason as a direct reduction.
/// attributed + unattributed == observed.
#[test]
fn key_operation_watchdog_trip_conserves_across_later_loss_seal_and_stage() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let flow = sign_flow();
    // Three calls seal and attribute.
    for call in flow[0..3].iter() {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut edge,
            &mut keyuse,
            &mut sink,
            call,
        );
    }
    assert_eq!(staging.reduced(), 3);
    // Two calls stage; their seal has not been applied yet.
    for call in flow[3..5].iter() {
        prepare_call(&mut scene, &mut staging, call);
    }
    assert_eq!(staging.staged_len(), 2);
    staging.note_watchdog_trip();
    staging.note_watchdog_trip();
    assert_eq!(staging.watchdog_unsealed(), 2, "the trip counts both once");
    assert_eq!(staging.staged_len(), 0, "the trip takes the staged calls");
    // A seal arriving after the trip attributes nothing.
    if let Ok(success) = scene.seal() {
        let _ = staging.apply_seal(
            &success,
            &scene.model,
            scene.adapter.ledger_mut(),
            &mut edge,
            &mut keyuse,
            instance,
            &mut sink,
            None,
        );
    }
    assert_eq!(staging.reduced(), 3, "no post-trip seal replays");
    // A loss after the trip disposes nothing again.
    assert_eq!(
        staging.dispose_below_barrier(None, Some(scene.adapter.ledger_mut())),
        0
    );
    // A later call cannot stage; the driver reduces it direct and
    // it counts once under the watchdog reason.
    let admitted = admit_call_input(&mut scene, &flow[5]);
    let facts = admitted.s1_facts().clone();
    let origin = EffectOrigin::from(&facts);
    assert!(
        staging
            .stage(
                facts.clone(),
                origin,
                admitted.h0_ordinal(),
                scene.adapter.ledger_mut()
            )
            .is_err(),
        "no stage after the trip"
    );
    staging.note_direct_reduction(&facts.function);
    assert!(!staging.resume_joint(), "a tripped feed never resumes");

    let observations = commit(72, &[&staging], &scene.model.project(), &keyuse);
    let unattributed: u64 = observations.unattributed.iter().map(|row| row.count).sum();
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "watchdog_no_progress",
            count: 3,
        }],
        "{:?}",
        observations.unattributed
    );
    let observed = 6u64;
    assert_eq!(
        staging.reduced() + unattributed,
        observed,
        "conservation: attributed + unattributed = observed"
    );
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "authority_lost"),
        "a tripped lane is partial, its exact rows kept"
    );
}

/// v0.7.0 issue 3: a clean resume clears the `authority_lost` latch.
/// Real loss latches first (partial, reason named, the disposed call
/// counted); after the feed resumes Joint at a clean point the
/// section reads populated while the closed segment's loss stays
/// counted beside it — never a silent empty success, never a stuck
/// latch over complete rows.
#[test]
fn key_operation_clean_resume_clears_loss_latch() {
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
    assert!(staging.degraded_loss(), "real loss latches");
    let lost = commit(3, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (lost.status, lost.reason),
        (ObsStatus::Partial, "authority_lost"),
        "real loss latches before any resume"
    );
    assert!(
        staging.resume_joint(),
        "a resumable loss resumes at a clean point"
    );
    assert!(
        !staging.degraded_loss(),
        "the clean resume clears the loss latch"
    );
    let resumed = commit(4, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (resumed.status, resumed.reason),
        (ObsStatus::Populated, "none"),
        "resumed tracking reads populated, not lost"
    );
    assert_eq!(
        resumed.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 1,
        }],
        "the closed segment's loss stays counted: {:?}",
        resumed.unattributed
    );
}

/// Keyrows B3: the ingest-break void names a resumable fenced
/// fallback gap, so calls staged past the void replay as
/// unknown-key rows; AdapterInvalidated stays non-resumable
/// Fallback on its own paths.
#[test]
fn joint_ingest_break_loss_is_resumable_fenced_fallback() {
    assert!(crate::semantics_key_use::segment_resumable_after(
        JournalGap::IngestBreakLoss
    ));
    assert_eq!(
        crate::semantics_key_use::disposition_of(JournalGap::IngestBreakLoss),
        crate::semantics_key_use::SealFailureDisposition::Fallback
    );
}

/// Scope-round Step 5 pin: only the ingest-break void is named as
/// resumable fenced fallback — audit voids keep their own
/// dispositions (the two fault gaps never resume; a seal-time
/// ResourceUnavailable refusal falls back, while the audit void
/// carrying it upgrades to history loss and ends feeds degraded).
#[test]
fn joint_void_gaps_keep_their_own_resumability() {
    use crate::semantics_key_use::SealFailureDisposition;
    // The fault gaps end history without a clean point on this feed.
    for gap in [JournalGap::FaultChanged, JournalGap::FaultUnreadable] {
        assert_eq!(
            crate::semantics_key_use::disposition_of(gap),
            SealFailureDisposition::HistoryLoss,
            "{gap:?} is history loss"
        );
        assert!(
            !crate::semantics_key_use::segment_resumable_after(gap),
            "{gap:?} never resumes"
        );
    }
    // A seal-time ResourceUnavailable refusal with retained
    // custody is proof-only: fall back, never dispose. (An audit
    // void carrying it with resource_refused upgrades to history
    // loss instead and ends feeds degraded — pinned by the
    // resource-void fanout twin.)
    assert_eq!(
        crate::semantics_key_use::disposition_of(JournalGap::ResourceUnavailable),
        SealFailureDisposition::Fallback,
    );
    assert!(
        crate::semantics_key_use::segment_resumable_after(JournalGap::ResourceUnavailable),
        "the proof-only gap stays resumable"
    );
    // The remaining audit-void gaps stay resumable history loss.
    for gap in [
        JournalGap::H3Loss,
        JournalGap::Discarded,
        JournalGap::Malformed,
        JournalGap::CounterUnprovable,
    ] {
        assert_eq!(
            crate::semantics_key_use::disposition_of(gap),
            SealFailureDisposition::HistoryLoss,
            "{gap:?} is history loss"
        );
        assert!(
            crate::semantics_key_use::segment_resumable_after(gap),
            "{gap:?} stays resumable"
        );
    }
}

/// Keyrows B1 twin: a voided feed stores the void's fence at its
/// fenced fallback close, and a receipt cut below that fence never
/// resumes Joint — re-selection (Task 3) is the only way back.
#[test]
fn key_operation_below_fence_receipt_never_resumes() {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    assert_eq!(
        bootstrap.birth_cut(),
        0,
        "the scripted receipt cuts at zero"
    );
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
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    assert!(
        !staging.resume_joint(),
        "a receipt cut below the recorded fence never resumes"
    );
    assert_eq!(staging.mode(), crate::semantics_key_use::FeedMode::S1Only);
}

/// Scope-round fence twin: a later local ending (ordered fallback)
/// never clears the recorded void fence — the fence is a running
/// maximum, so a below-fence receipt still refuses after the fallback
/// instead of resuming onto history the seal would refuse.
#[test]
fn key_operation_ordered_fallback_keeps_recorded_void_fence() {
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
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    let (replayed, _) =
        staging.ordered_fallback(&mut edge, &mut keyuse, instance, &mut sink, None, None);
    assert_eq!(replayed, 0, "staging already drained by the replay");
    assert!(
        !staging.resume_joint(),
        "the void fence survives the local ending"
    );
    assert_eq!(staging.mode(), crate::semantics_key_use::FeedMode::S1Only);
    assert_eq!(
        staging.segment_fence_for_test(),
        Some(1),
        "the local ending keeps the recorded fence value"
    );
}

/// Scope-round I2 twin: a below-fence resume refusal offers its
/// deferral for disclosure exactly once per recorded fence — the
/// first take reports it, later takes stay silent until a new void
/// re-arms, and a healthy feed offers nothing.
#[test]
fn key_operation_below_fence_deferral_takes_once_per_fence() {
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
    assert!(matches!(
        outcome,
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    assert!(
        !staging.resume_joint(),
        "the cut-zero receipt sits below the fence"
    );
    assert!(
        staging.take_below_fence_deferral(),
        "the first refusal discloses its deferral"
    );
    assert!(
        !staging.take_below_fence_deferral(),
        "later refusals stay silent on the same fence"
    );
    // Re-arm leg: a later void raising the fence discloses again.
    // The feed seam ignores failures once S1Only (frame delivery
    // records the running maximum there — pinned by the S1 twin),
    // so the test drives the recorded fence directly.
    staging.record_fence_for_test(Some(2));
    assert_eq!(
        staging.segment_fence_for_test(),
        Some(2),
        "the later void raises the recorded fence"
    );
    assert!(
        staging.take_below_fence_deferral(),
        "the raised fence re-arms disclosure"
    );
    assert!(
        !staging.take_below_fence_deferral(),
        "the new fence latches again"
    );
    // A healthy feed (no recorded fence) offers no deferral.
    let mut fresh = JointStaging::select_joint(Some(&bootstrap));
    assert!(
        !fresh.take_below_fence_deferral(),
        "nothing below no fence defers"
    );
}

/// Healthy twin: a receipt cut AT the recorded fence resumes — the
/// fence covers strictly below it, like the seal and attestation
/// checks.
#[test]
fn key_operation_at_fence_receipt_resumes() {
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
    failure.fence = Some(0);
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
        crate::semantics_key_use::FailureApplyOutcome::FellBack { replayed: 1 }
    ));
    assert!(
        staging.resume_joint(),
        "a receipt cut at the recorded fence resumes"
    );
}

/// A voided feed reseeds onto a fresh receipt at or above its recorded
/// fence: H3 loss ends the segment degraded (history disposed,
/// `authority_lost`); the old cut-zero receipt never resumes, but a fresh
/// attach receipt at the fence (or above it) starts a new Joint segment
/// with the closed segment's loss still counted. Later seals attribute.
#[test]
fn key_operation_reseed_after_fenced_h3_loss_succeeds() {
    for fresh_cut in [1u64, 2u64] {
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        assert_eq!(bootstrap.birth_cut(), 0);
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
        assert!(
            matches!(
                outcome,
                crate::semantics_key_use::FailureApplyOutcome::Degraded { disposed: 1 }
            ),
            "H3 loss disposes: {outcome:?}"
        );
        assert_eq!(staging.mode(), FeedMode::S1Only);
        assert!(staging.degraded_loss());
        assert_eq!(staging.segment_fence_for_test(), Some(1));
        assert!(
            !staging.resume_joint(),
            "the old cut-zero receipt below the fence never resumes"
        );
        let fresh = BootstrapReceipt::scripted(
            bootstrap.proof(),
            BirthKind::AttachObserved,
            fresh_cut,
            bootstrap.closure_generation(),
        );
        assert!(
            staging.reselect_joint(&fresh),
            "a fresh receipt at/above the fence reseeds (cut {fresh_cut})"
        );
        assert_eq!(staging.mode(), FeedMode::Joint);
        assert_eq!(staging.selected_receipt(), Some(&fresh));
        assert!(!staging.degraded_loss());
        assert!(!staging.fell_back());
        assert_eq!(staging.history_disposed(), 1);
        assert_eq!(staging.history_disposed_since_resume(), 0);
        prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        );
        assert_eq!(staging.staged_len(), 1, "new calls stage Joint again");
    }
}

/// A tainted fallback never reseeds onto the same proof: the domain
/// cannot audit (its seals would fall back forever), so arming a new
/// Joint segment would stage into a stuck session until the commit
/// lane spends its re-arm bound and stops. The feed stays S1Only with
/// its fallback counted; only a superseding fresh incarnation (new
/// proof) may reseed.
#[test]
fn key_operation_reseed_after_tainted_fallback_refuses_same_proof() {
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
        JournalGap::DomainTainted,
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
            crate::semantics_key_use::FailureApplyOutcome::FellBack { .. }
        ),
        "a tainted seal falls back: {outcome:?}"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(staging.fell_back());
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        !staging.reselect_joint(&fresh),
        "a tainted segment never reseeds onto the same proof"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(staging.fell_back(), "the fallback stays counted");
}

/// An ordered capacity fallback (transient, base-resumable) still
/// reseeds onto the same proof: only proof-destroyed fallbacks refuse.
#[test]
fn key_operation_reseed_after_ordered_fallback_allows_same_proof() {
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
    let (replayed, _) = staging.ordered_fallback(
        &mut edge,
        &mut keyuse,
        instance,
        &mut sink,
        Some(scene.adapter.ledger_mut()),
        None,
    );
    assert_eq!(replayed, 1, "the staged call replays S1-direct");
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(staging.fell_back());
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(
        staging.reselect_joint(&fresh),
        "a transient fallback reseeds onto the same proof"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
}

/// A reseeded segment that stages into stuck audits degrades back to
/// S1 instead of wedging the lane: four consecutive stuck passes
/// (within the streak gap) end the segment with a cooldown, so the
/// commit lane never spends its re-arm bound on one reseed.
#[test]
fn key_operation_reseeded_segment_stuck_four_passes_degrades() {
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
    assert!(
        matches!(
            outcome,
            crate::semantics_key_use::FailureApplyOutcome::Degraded { .. }
        ),
        "H3 loss ends the segment: {outcome:?}"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    assert!(staging.reselect_joint(&fresh), "the loss reseeds");
    assert_eq!(staging.mode(), FeedMode::Joint);
    for (i, ns) in [0u64, 1_000_000_000, 2_000_000_000].into_iter().enumerate() {
        assert!(
            !staging.note_reseeded_stuck_pass(ns),
            "streak {} keeps Joint",
            i + 1
        );
        assert_eq!(staging.mode(), FeedMode::Joint);
    }
    assert!(
        staging.note_reseeded_stuck_pass(3_000_000_000),
        "the fourth consecutive stuck pass degrades"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(staging.degraded_loss());
    assert!(!staging.reseed_eligible(), "cooling feeds queue nothing");
}
