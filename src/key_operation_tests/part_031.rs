
/// Scattered stuck passes (beyond the streak gap) never degrade a
/// reseeded segment, and the twenty-pass cooldown ticks back to
/// eligible exactly when served.
#[test]
fn key_operation_reseeded_segment_scattered_stuck_never_degrades() {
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
    // Minute-scattered transients (20 s apart, past the 15 s window)
    // never chain: healthy hosts keep Joint through rare interruptions.
    // Trip-paced stuck (6 s apart) DOES chain now (see the trip-paced
    // pin): audit no-progress trips fire every 6 s on seal-stuck
    // sessions, and the old 5 s window broke every such streak.
    for ns in [
        0u64,
        20_000_000_000,
        40_000_000_000,
        60_000_000_000,
        80_000_000_000,
    ] {
        assert!(
            !staging.note_reseeded_stuck_pass(ns),
            "scattered stuck never degrades"
        );
    }
    assert_eq!(staging.mode(), FeedMode::Joint);
    for i in 0..3u64 {
        assert!(
            !staging.note_reseeded_stuck_pass(100_000_000_000 + i * 1_000_000_000),
            "fresh streak {} keeps Joint",
            i + 1
        );
    }
    assert!(
        staging.note_reseeded_stuck_pass(103_000_000_000),
        "the fourth consecutive stuck pass degrades"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(!staging.reseed_eligible());
    for _ in 0..19 {
        staging.tick_reseed_cooldown();
    }
    assert!(
        !staging.reseed_eligible(),
        "nineteen ticks do not serve the cooldown"
    );
    staging.tick_reseed_cooldown();
    assert!(staging.reseed_eligible(), "the cooldown resumes next pass");
}

/// Trip-paced stuck degrades: audit no-progress trips fire every 6 s
/// on seal-stuck sessions, so a reseeded segment abandoned trip after
/// trip must chain its streak and degrade (live acc20m2: 5 s gaps
/// broke every streak, the feed staged 800 calls a trip forever,
/// and the lane died on the re-arm bound). Four 6 s-spaced stuck
/// passes degrade; the 2.5-trip-period window still breaks
/// minute-scattered transients (see the scattered pin).
#[test]
fn key_operation_reseeded_segment_trip_paced_stuck_degrades() {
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
    for (i, ns) in [0u64, 6_000_000_000, 12_000_000_000]
        .into_iter()
        .enumerate()
    {
        assert!(
            !staging.note_reseeded_stuck_pass(ns),
            "trip-paced streak {} keeps Joint",
            i + 1
        );
        assert_eq!(staging.mode(), FeedMode::Joint);
    }
    assert!(
        staging.note_reseeded_stuck_pass(18_000_000_000),
        "the fourth trip-paced stuck pass degrades"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only);
}

/// A pristine Joint feed (never reseeded) never degrades through the
/// reseeded-segment path: the liveness backstop covers only reseed
/// arms, never base behavior.
#[test]
fn key_operation_pristine_segment_stuck_never_degrades() {
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for i in 0..10u64 {
        assert!(
            !staging.note_reseeded_stuck_pass(i * 1_000_000_000),
            "pristine feeds never degrade here"
        );
    }
    assert_eq!(staging.mode(), FeedMode::Joint);
}

/// The watchdog trip ends a reseeded segment: later stuck passes
/// neither degrade nor clobber the watchdog window, and direct
/// reductions still count under it.
#[test]
fn key_operation_reseeded_segment_watchdog_trip_unmarks() {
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
    assert!(staging.note_watchdog_trip());
    assert_eq!(staging.mode(), FeedMode::S1Only);
    assert!(staging.watchdog_tripped());
    for i in 0..5u64 {
        assert!(
            !staging.note_reseeded_stuck_pass(i * 1_000_000_000),
            "a watchdog-tripped feed never degrades here"
        );
    }
    let unsealed = staging.watchdog_unsealed();
    staging.note_direct_reduction("C_Sign");
    assert_eq!(
        staging.watchdog_unsealed(),
        unsealed + 1,
        "the watchdog window survives stuck passes"
    );
}

/// v080 joint-wedge (b) reseed: a fallback-doomed feed whose staging never
/// drained (seals never cover a receiptless feed) reseeds onto a
/// superseding receipt: the reseed disposes the staged backlog first,
/// counted under the segment's reason, instead of refusing NoSegment
/// forever. RED before the fix: `try_reselect_joint` refused NoSegment
/// and the lane never resumed.
#[test]
fn key_operation_doomed_awaiting_reseed_disposes_staged_first() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for _ in 0..3 {
        prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        );
    }
    assert_eq!(staging.staged_len(), 3, "three calls staged");
    let old = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    staging.pose_fallback_segment_for_test(false, old);
    assert!(
        !staging.reseed_eligible(),
        "the staged backlog blocks plain reseed"
    );
    assert!(
        staging.reseed_doomed_awaiting(),
        "the doomed feed awaits its mint"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof().superseding_for_test(),
        BirthKind::AttachObserved,
        2,
        bootstrap.closure_generation(),
    );
    assert_eq!(
        staging.try_reselect_joint(&fresh),
        Ok(()),
        "the reseed installs"
    );
    assert_eq!(staging.staged_len(), 0, "the backlog disposed");
    assert_eq!(
        staging.degraded_fallback_direct(),
        3,
        "each disposed call counts under the segment's reason"
    );
    assert_eq!(
        staging.pending_releases_for_test(),
        3,
        "each disposed call releases its ledger charge"
    );
    assert_eq!(staging.mode(), FeedMode::Joint, "the feed resumes Joint");
}

/// v080 joint-wedge guard twins: only a fallback-doomed feed disposes
/// its backlog ahead of a reseed. A loss-ended feed with staged calls
/// (its seals still drain it) refuses NoSegment and keeps staging;
/// a stuck-barred feed names its bar (not the backlog) and keeps
/// staging for the lift. (Watchdog-tripped feeds cannot stage, so
/// the tripped arm needs no twin: tripped implies empty staging.)
#[test]
fn key_operation_loss_staged_feed_keeps_staging_on_superseding() {
    use crate::semantics_key_use::ReselectRefusal;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for _ in 0..2 {
        prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        );
    }
    staging.pose_void_ended_for_test(7);
    assert!(
        !staging.reseed_doomed_awaiting(),
        "loss is not doom: seals still drain this feed"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof().superseding_for_test(),
        BirthKind::AttachObserved,
        2,
        bootstrap.closure_generation(),
    );
    assert_eq!(
        staging.try_reselect_joint(&fresh),
        Err(ReselectRefusal::NoSegment),
        "loss plus backlog waits for seals, never disposes"
    );
    assert_eq!(staging.staged_len(), 2, "staging intact");
    assert_eq!(staging.mode(), FeedMode::S1Only);
}

#[test]
fn key_operation_barred_staged_feed_names_its_bar_on_superseding() {
    use crate::semantics_key_use::ReselectRefusal;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    for _ in 0..2 {
        prepare_call(
            &mut scene,
            &mut staging,
            &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        );
    }
    let old = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        1,
        bootstrap.closure_generation(),
    );
    staging.pose_fallback_segment_for_test(false, old);
    staging.pose_stuck_bar_for_test();
    assert!(
        !staging.reseed_doomed_awaiting(),
        "barred feeds wait for their lift, not offers"
    );
    let fresh = BootstrapReceipt::scripted(
        bootstrap.proof().superseding_for_test(),
        BirthKind::AttachObserved,
        2,
        bootstrap.closure_generation(),
    );
    assert_eq!(
        staging.try_reselect_joint(&fresh),
        Err(ReselectRefusal::StuckBarred),
        "the bar names itself, not the backlog"
    );
    assert_eq!(staging.staged_len(), 2, "staging intact for the lift");
    assert_eq!(staging.mode(), FeedMode::S1Only);
}

/// A fresh proof never reseeds onto a stuck-degraded feed until a
/// void opens a new era: piling a fresh segment onto stuck audits
/// re-arms the stuck session and spends the lane's interruption
/// budget (seen live: Staging lane stops within ~2 s of such a
/// reseed, while identical stuck pressure rides S1-forever without
/// one). Same-proof F6 behavior is untouched (see the pin below).
#[test]
fn key_operation_reseed_fresh_barred_after_stuck_degrade_until_void() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SCOPE_LOST,
    };

    let instance = RegistryInstanceId::from_raw(3);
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
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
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
    // K0 exit-doomed by a void; K1 mints and reseeds fresh.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let admitted = scene.fixture.admit_function("C_CreateObject");
    let k1 = scene
        .adapter
        .attest_key(&admitted)
        .expect("a dead fenced binding rebinds");
    assert_ne!(k1, scene.proof, "K1 mints past the exit doom");
    let grant = SessionBirthGrant::scripted(
        k1,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let receipt1 = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    assert!(staging.reselect_joint(&receipt1), "the fresh birth reseeds");
    // Four chained stuck passes degrade it.
    for i in 0..4u64 {
        assert_eq!(
            staging.note_reseeded_stuck_pass(i * 1_000_000_000),
            i == 3,
            "pass {i} degrades only at four"
        );
    }
    assert_eq!(staging.mode(), FeedMode::S1Only);
    for _ in 0..crate::semantics_key_use::RESEED_COOLDOWN_PASSES {
        staging.tick_reseed_cooldown();
    }
    // K1 dooms capably at seal time, with no further void; new proof
    // mints K2 — whose reseed is barred (stuck, no new era).
    // Paired doom admission (the staged BEGIN matches it exactly,
    // so the seal dooms on it instead of waiting).
    let mut doom_get = ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0);
    doom_get.session = Some(SESSION);
    doom_get.input0 = Some((0xBEEF_BEEF_BEEF_BEEF, 1));
    let admitted = admit_call_input(&mut scene, &doom_get);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("doom admission attests");
    let doom_begin = scene
        .paired_begins
        .remove(&admitted.h0_ordinal())
        .expect("paired BEGIN");
    scene.ingest(&doom_begin);
    scene.ingest_ordinary(ordinary_for(&doom_begin, CkRv::SESSION_HANDLE_INVALID.0));
    let record =
        decode_journal_record(&doom_begin, &scene.descriptors).expect("paired BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("BEGIN input")
    };
    let abandon = abandon_bytes(
        scene.thread,
        native.sequence(),
        JOURNAL_REASON_SCOPE_LOST,
        (COOKIE, EXEC),
    );
    scene.ingest(&abandon);
    scene.install_closure();
    let doom_audit = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
        scene.fixture.attachment().generation(),
    );
    let doom_evidence = SessionBirthEvidence::scripted_for_receipt(&receipt1);
    let mut doom_births = ScriptedBirthSource::once(doom_evidence);
    let doom_cell = SteadyFaultCell(8);
    let doom = scene
        .adapter
        .seal(
            &mut scene.model,
            &doom_audit,
            &receipt1,
            scene.adapter.consumed_frontier(),
            &mut doom_births,
            &doom_cell,
        )
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(SESSION);
    let (_, _, k2) = ingest_and_attest(&mut scene, &create);
    assert_ne!(k2, k1, "new proof mints K2 past the capable doom");
    let grant2 = SessionBirthGrant::scripted(
        k2,
        BirthKind::AbsenceAppearance,
        fence + 1,
        scene.fixture.attachment().generation(),
    );
    let receipt2 = BootstrapReceipt::attest(&scene.adapter, &grant2).expect("fence birth attests");
    assert_eq!(
        staging.try_reselect_joint(&receipt2),
        Err(crate::semantics_key_use::ReselectRefusal::StuckBarred),
        "a fresh reseed onto stuck audits refuses, cooldown served or not"
    );
    assert!(
        !staging.reselect_joint(&receipt2),
        "the bool mirror refuses too"
    );
    assert_eq!(staging.mode(), FeedMode::S1Only, "S1 rides it out");
}

/// A void opens a new era: the stuck bar lifts and the waiting fresh
/// proof reseeds. Same pose as the barred twin through the degrade,
/// then a void delivers to the feed before K2's reseed.
#[test]
fn key_operation_reseed_fresh_allowed_after_void_clears_bar() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SCOPE_LOST,
    };

    let instance = RegistryInstanceId::from_raw(3);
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
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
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
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&admitted).expect("call attests");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0));
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    scene.ingest(&abandon);
    let failure = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the moved cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let fence = failure.fence.expect("a void fences");
    let admitted = scene.fixture.admit_function("C_CreateObject");
    let k1 = scene
        .adapter
        .attest_key(&admitted)
        .expect("a dead fenced binding rebinds");
    let grant = SessionBirthGrant::scripted(
        k1,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let receipt1 = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    assert!(staging.reselect_joint(&receipt1), "the fresh birth reseeds");
    for i in 0..4u64 {
        assert_eq!(
            staging.note_reseeded_stuck_pass(i * 1_000_000_000),
            i == 3,
            "pass {i} degrades only at four"
        );
    }
    for _ in 0..crate::semantics_key_use::RESEED_COOLDOWN_PASSES {
        staging.tick_reseed_cooldown();
    }
    // Paired doom admission (the staged BEGIN matches it exactly,
    // so the seal dooms on it instead of waiting).
    let mut doom_get = ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0);
    doom_get.session = Some(SESSION);
    doom_get.input0 = Some((0xBEEF_BEEF_BEEF_BEEF, 1));
    let admitted = admit_call_input(&mut scene, &doom_get);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("doom admission attests");
    let doom_begin = scene
        .paired_begins
        .remove(&admitted.h0_ordinal())
        .expect("paired BEGIN");
    scene.ingest(&doom_begin);
    scene.ingest_ordinary(ordinary_for(&doom_begin, CkRv::SESSION_HANDLE_INVALID.0));
    let record =
        decode_journal_record(&doom_begin, &scene.descriptors).expect("paired BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("BEGIN input")
    };
    let abandon = abandon_bytes(
        scene.thread,
        native.sequence(),
        JOURNAL_REASON_SCOPE_LOST,
        (COOKIE, EXEC),
    );
    scene.ingest(&abandon);
    scene.install_closure();
    let doom_audit = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
        scene.fixture.attachment().generation(),
    );
    let doom_evidence = SessionBirthEvidence::scripted_for_receipt(&receipt1);
    let mut doom_births = ScriptedBirthSource::once(doom_evidence);
    let doom_cell = SteadyFaultCell(8);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &doom_audit,
            &receipt1,
            scene.adapter.consumed_frontier(),
            &mut doom_births,
            &doom_cell,
        )
        .expect_err("seal-time doom refuses");
    // A new void delivers to the feed: the bar lifts.
    staging.record_fence_for_test(Some(fence + 1));
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.session = Some(SESSION);
    let (_, _, k2) = ingest_and_attest(&mut scene, &create);
    assert_ne!(k2, k1, "new proof mints K2 past the capable doom");
    let grant2 = SessionBirthGrant::scripted(
        k2,
        BirthKind::AbsenceAppearance,
        fence + 1,
        scene.fixture.attachment().generation(),
    );
    let receipt2 = BootstrapReceipt::attest(&scene.adapter, &grant2).expect("fence birth attests");
    assert!(
        staging.reselect_joint(&receipt2),
        "a void clears the bar: the fresh birth reseeds"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
}

/// Same-proof F6 behavior is untouched by the fresh-proof bar: after
/// a stuck-degrade and a served cooldown, the same proof reseeds
/// exactly as before (pin — passes with and without the bar).
#[test]
fn key_operation_reseed_same_proof_allowed_after_cooldown_despite_degrade() {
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
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let (outcome, _) = staging.apply_algorithm_failure_for_test(
        &failure,
        &mut clean,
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
    for i in 0..4u64 {
        assert_eq!(
            staging.note_reseeded_stuck_pass(i * 1_000_000_000),
            i == 3,
            "pass {i} degrades only at four"
        );
    }
    for _ in 0..crate::semantics_key_use::RESEED_COOLDOWN_PASSES {
        staging.tick_reseed_cooldown();
    }
    let retry = BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        2,
        bootstrap.closure_generation(),
    );
    assert!(
        staging.reselect_joint(&retry),
        "same proof retries after cooldown, bar or no bar"
    );
    assert_eq!(staging.mode(), FeedMode::Joint);
}
