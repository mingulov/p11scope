
/// P4-M4 through the link: ALREADY_INITIALIZED is a benign no-op —
/// no mint, no end, no void, no contradiction — and P4-M2 argument 0
/// is never a session: two session words behave identically.
#[test]
fn key_operation_lifecycle_initialize_already_is_benign_noop() {
    use crate::semantics_objects::{Lifetime, ObjectGap, SessionState};
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let sessions_before = scene.model.project().sessions.len();
    for word in [7u64, 8u64] {
        let mut already =
            ShapedS1::shaped("C_Initialize", CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 0, 0);
        already.session = Some(word);
        let (facts, _) = drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &already,
        );
        observe_direct(&mut direct, &mut direct_sink, &facts);
    }
    let projection = scene.model.project();
    assert_eq!(
        projection.sessions.len(),
        sessions_before,
        "argument 0 never names a session"
    );
    assert!(
        projection
            .objects
            .iter()
            .all(|view| matches!(view.lifetime, Lifetime::Live)),
        "ALREADY ends nothing"
    );
    assert!(
        projection
            .sessions
            .iter()
            .all(|s| matches!(s.state, SessionState::Live)),
        "ALREADY closes nothing"
    );
    assert_eq!(projection.gap(ObjectGap::UnseenFinalize), 0);
    assert_s1_equal(&joint, &direct);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the live use stands");
    assert_eq!(
        (row.started, row.active, row.key_join_lost),
        (1, 1, 0),
        "the use stays live across benign ALREADYs"
    );
}

/// Unknown-output copy/find invent nothing: copy reports its
/// unreadable output, the find sequence stays silent, and a later use
/// still populates proved rows through the commit.
#[test]
fn key_operation_lifecycle_copy_find_unknown_output_invents_nothing() {
    use crate::semantics_objects::ObjectGap;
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
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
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
        "an unreadable copy output mints no view"
    );
    assert!(
        scene.model.project().gap(ObjectGap::OutputUnreadable) >= 1,
        "the missing output is counted, never guessed"
    );
    for name in ["C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal"] {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped(name, CkRv::OK.0, 0, 0),
        );
    }
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "an absent find tail invents no views"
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the completed use rows proved");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 1, 0, 0)
    );
    assert!(
        committed
            .gaps
            .iter()
            .any(|gap| gap.reason == "output_unreadable"),
        "the copy gap survives to the projection"
    );
}

/// 6.07a delivery gate: close-all retires uncertain, a successful
/// finalize ends the era inside its seal, a later quantum on the
/// ended domain is refused at conversion, a failed finalize keeps
/// state, and the unlinked lane twin reports journal_unavailable —
/// with status/reason/row/bucket behavior committed at every stage.
#[test]
fn key_operation_lifecycle_close_all_finalize_commit_link() {
    use crate::key_operation_projection::producer::commit_with_journal_linked;
    use crate::semantics_objects::{Lifetime, ObjectGap, SessionState};
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    // Stage 1: a healthy use populates proved rows.
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("stage 1 rows the live use");
    assert_eq!((row.started, row.active), (1, 1));
    assert_eq!(committed.budgets.key_occupied, 1);
    assert_eq!(committed.objects.len(), 1);
    assert_eq!(committed.objects[0].lifetime, "live");
    // Stage 2: close-all over unknown seal scopes retires uncertain.
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CloseAllSessions", CkRv::OK.0, 0, 0),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    assert_s1_equal(&joint, &direct);
    let projection = scene.model.project();
    assert!(
        projection.objects.iter().all(|view| matches!(
            view.lifetime,
            Lifetime::Retired(ObjectGap::CloseAllUncertain)
        )),
        "uncertain close-all retires, never destroys"
    );
    assert!(
        projection
            .sessions
            .iter()
            .all(|s| matches!(s.state, SessionState::Ended(ObjectGap::CloseAllUncertain)))
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("stage 2 keeps the use row");
    assert_eq!((row.active, row.key_join_lost), (0, 1));
    assert_eq!(committed.objects[0].lifetime, "retired");
    assert_eq!(
        committed.objects[0].lifetime_reason,
        Some("close_all_uncertain")
    );
    // Stage 3: a successful finalize ends a live era inside its
    // seal (fresh scene: finalize retires live views, and stage 2
    // already retired this scene's). The commit shows the ended era
    // honestly; a later quantum on the ended domain is refused at
    // conversion — nothing joins across the split.
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    let (facts, _) = drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Finalize", CkRv::OK.0, 0, 0),
    );
    observe_direct(&mut direct, &mut direct_sink, &facts);
    assert_s1_equal(&joint, &direct);
    let projection = scene.model.project();
    assert!(
        projection
            .objects
            .iter()
            .all(|view| matches!(view.lifetime, Lifetime::AccessEnded(ObjectGap::Finalize))),
        "finalize ends every view with its own reason"
    );
    assert!(
        projection
            .sessions
            .iter()
            .all(|s| !matches!(s.state, SessionState::Live)),
        "finalize ends every session"
    );
    let committed = commit(3, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none"),
        "the Joint feed commits the ended era honestly"
    );
    assert_eq!(committed.objects[0].lifetime, "access_ended");
    assert_eq!(committed.objects[0].lifetime_reason, Some("finalize"));
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("stage 3 keeps the use row");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 0, 0, 1),
        "the live binding closes to key_join_lost exactly once"
    );
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let failure = scene.seal().expect_err("nothing joins across the split");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert!(
        scene
            .model
            .project()
            .objects
            .iter()
            .all(|view| matches!(view.lifetime, Lifetime::AccessEnded(ObjectGap::Finalize))),
        "the refused quantum changes nothing"
    );
    // Stage 4: a failed finalize keeps state (twin scene).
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
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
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
        &ShapedS1::shaped("C_Finalize", CkRv::FUNCTION_FAILED.0, 0, 0),
    );
    assert!(joint.has_live_operations(), "failed finalize keeps S1 live");
    let committed = commit(4, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("failed finalize keeps the live use");
    assert_eq!((row.started, row.active, row.key_join_lost), (1, 1, 0));
    assert_eq!(committed.objects[0].lifetime, "live");
    // Stage 5, ruled contract: the same populated model through a
    // lane with no live Joint feed reports partial with the named
    // live_joint_feed_absent reason — retained rows publish as
    // partial history, never unavailable (owner "data always" +
    // "partial, never stop").
    let s1only = JointStaging::select_s1_only();
    let unlinked = commit_with_journal_linked(
        5,
        &[&s1only],
        &scene.model.project(),
        &keyuse,
        &crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default(),
        false,
    );
    assert_eq!(unlinked.status, ObsStatus::Partial);
    assert_eq!(unlinked.reason, "live_joint_feed_absent");
    assert_eq!(unlinked.objects.len(), 1, "rows stay beside partial");
}

/// Object handle reuse retires the old view and mints the new one,
/// and inaccessible attribute reads establish nothing: a SENSITIVE
/// GetAttributeValue records its unavailable queries without
/// inventing values. The commit carries both rows honestly.
#[test]
fn key_operation_lifecycle_handle_reuse_and_inaccessible_attributes() {
    use crate::semantics_objects::{FieldState, Lifetime, ObjectGap, QueryStatus, field_index};
    use p11scope_ebpf_common::object_policy::SafeAttributeKind;
    const H1: u64 = 0xA1A1_0001;
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut create = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    create.result = Some(H1);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &create,
    );
    let mut reuse = ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0);
    reuse.result = Some(H1);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &reuse,
    );
    let mut get = ShapedS1::shaped("C_GetAttributeValue", CkRv::ATTRIBUTE_SENSITIVE.0, 0, 0);
    get.input0 = Some((H1, 1));
    get.getattr_cells = vec![(1u8, 3u8, 0u16), (2u8, 3u8, 0u16)];
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    let projection = scene.model.project();
    assert_eq!(projection.objects.len(), 2);
    assert!(
        projection
            .objects
            .iter()
            .any(|view| matches!(view.lifetime, Lifetime::Retired(ObjectGap::HandleReuse))),
        "the reused old view retires"
    );
    let live = projection
        .objects
        .iter()
        .find(|view| matches!(view.lifetime, Lifetime::Live))
        .expect("the reuse mints a live view");
    for kind in [SafeAttributeKind::Class, SafeAttributeKind::KeyType] {
        assert_eq!(
            live.established.field(kind),
            FieldState::Unknown,
            "inaccessible reads establish nothing"
        );
        assert_eq!(
            live.queries[field_index(kind)],
            QueryStatus::Unavailable,
            "the unavailable query is recorded"
        );
    }
    assert_eq!(live.label, None, "no label without values");
    let mut destroy = ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0);
    destroy.input0 = Some((H1, 1));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    assert_eq!(committed.objects.len(), 2);
    assert!(
        committed
            .objects
            .iter()
            .any(|row| row.lifetime == "retired" && row.lifetime_reason == Some("handle_reuse")),
        "the retired row keeps its reason"
    );
    let destroyed = committed
        .objects
        .iter()
        .find(|row| row.lifetime == "destroyed")
        .expect("the reuse target destroys");
    assert_eq!(destroyed.queries.class, "unavailable");
    assert_eq!(destroyed.queries.key_type, "unavailable");
    assert_eq!(destroyed.label, None);
}

/// P4 first-initialize through seal (finding 1): fresh independently
/// attested birth, Initialize OK first (no prior create/open), then
/// create/getattr/SignInit/Sign. No unseen_finalize, populated rows.
/// Includes one batched seal plus a duplicate-success twin.
#[test]
fn key_operation_lifecycle_first_initialize_through_seal() {
    use crate::semantics_objects::{Attribution, Lifetime, ObjectGap, SessionState};
    // Part A: separate seals, full link proof.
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
    assert_eq!(
        scene.model.project().gap(ObjectGap::UnseenFinalize),
        0,
        "first Initialize mints, never contradicts"
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let projection = scene.model.project();
    assert_eq!(
        projection.gap(ObjectGap::UnseenFinalize),
        0,
        "no unseen_finalize across the first era"
    );
    assert_eq!(projection.objects.len(), 1, "real populated rows");
    assert!(
        matches!(projection.objects[0].lifetime, Lifetime::Live),
        "the created view stays live"
    );
    assert!(
        projection
            .sessions
            .iter()
            .any(|s| matches!(s.state, SessionState::Live)),
        "sessions stay live"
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
        .expect("the completed use rows proved");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 1, 0, 0),
        "one started/completed keyed operation, no fallback/double replay"
    );
    // Part B: one batched seal (Initialize + create share a seal).
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_Initialize", CkRv::OK.0, 0, 0),
    );
    prepare_call(
        &mut scene,
        &mut staging,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let success = scene.seal().expect("batched quantum seals");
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
    assert_eq!(outcome, SealApplyOutcome::Held, "multicall holds S1");
    assert_eq!(refused, 0);
    let projection = scene.model.project();
    assert_eq!(
        projection.gap(ObjectGap::UnseenFinalize),
        0,
        "batched first Initialize mints"
    );
    assert_eq!(
        projection.objects.len(),
        1,
        "batched follow-on qualifies on the minted era"
    );
    // Part C: duplicate-success twin downgrades prior joins; ALREADY and
    // FUNCTION_FAILED mint nothing and contradict nothing.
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
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    assert!(
        joint.has_live_operations(),
        "the use is live before duplicate"
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Initialize", CkRv::OK.0, 0, 0),
    );
    let projection = scene.model.project();
    assert_eq!(projection.objects.len(), 1);
    let view = &projection.objects[0];
    assert_eq!(
        view.attribution,
        Attribution::Downgraded(ObjectGap::UnseenFinalize),
        "duplicate OK downgrades the published join"
    );
    assert_eq!(
        view.lifetime,
        Lifetime::Retired(ObjectGap::UnseenFinalize),
        "contradiction retires live continuity"
    );
    assert!(
        projection.gap(ObjectGap::UnseenFinalize) >= 1,
        "the duplicate contradiction is counted"
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the use row stands");
    assert_eq!(
        (row.started, row.active, row.key_join_lost),
        (1, 0, 1),
        "the ended binding closes to key_join_lost"
    );
    // ALREADY and FUNCTION_FAILED after a proved first success are benign
    // no-mint no-contradiction twins (fresh scenes to avoid the voided domain).
    for rv in [
        CkRv::CRYPTOKI_ALREADY_INITIALIZED.0,
        CkRv::FUNCTION_FAILED.0,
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
            &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        );
        let gaps_before = scene.model.project().gap(ObjectGap::UnseenFinalize);
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &ShapedS1::shaped("C_Initialize", rv, 0, 0),
        );
        let projection = scene.model.project();
        assert_eq!(
            projection.gap(ObjectGap::UnseenFinalize),
            gaps_before,
            "rv {rv:#x} contradicts nothing"
        );
        assert!(
            projection
                .objects
                .iter()
                .all(|view| matches!(view.lifetime, Lifetime::Live)),
            "rv {rv:#x} ends nothing"
        );
        assert!(joint.has_live_operations(), "rv {rv:#x} keeps S1 live");
    }
}
