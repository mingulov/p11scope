
#[test]
fn key_operation_n1_genuine_birth_bootstrap() {
    // N1(a): H9 Joint bootstrap needs no scripted birth receipt. The
    // same genuine-producer chain T3 pins (a natively published READY
    // marker naming the admitted exec, a real admission control row,
    // live held custody) observes, the issued grant attests, and the
    // Joint path replays on top of the observed receipt.
    use crate::attach::observe_exec_birth;
    use p11scope_ebpf_common::journal_marker::ready_word;

    let publisher = NativePublisher::build();
    let mut scene = JointScene::new();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(9, 1, create, 0);
    let paired_end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let p11scope_ebpf_common::object_journal::JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).expect("paired sighting END")
    else {
        panic!("END input")
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("sighting call attests");
    let generation = scene.fixture.attachment().generation();
    let (row, control, wins) = publisher.publish_stamped(&["0", "1"], generation);
    assert_eq!(wins, 1, "one real admission wins");
    let mut rows = NativeBirthRows { row, control };
    let (token, evidence) = observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("genuine producers observe");
    assert_eq!(evidence.image(), (COOKIE, EXEC));
    assert_eq!(evidence.marker_word(), ready_word(EXEC));
    let grant = SessionBirthGrant::issue_for_native_row_test(
        &token,
        proof,
        BirthKind::ExecMarker,
        0,
        generation,
        evidence,
    );
    // The sighting ingest T3 runs before attesting, on a spare
    // thread so the Joint flow's own sequencing stays untouched.
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("observed grant attests");
    // Fresh native words at seal: a second publisher run, pulled
    // through a new reader — never the first run's words (T3's
    // re-observation at seal, mirrored for the Joint bootstrap).
    let (fresh_row, fresh_control, _) = publisher.publish_stamped(&["0", "1"], generation);
    let mut fresh_rows = NativeBirthRows {
        row: fresh_row,
        control: fresh_control,
    };
    let (_, fresh) = observe_exec_birth(
        &mut fresh_rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("fresh words re-observe");
    // Settle the sighting pair on its own seal so each Joint
    // quantum below settles exactly its own call.
    let pre = scene
        .seal_with_birth(&birth, fresh)
        .expect("sighting pair seals");
    assert_eq!(pre.prefix.settled().len(), 1, "sighting pair settles alone");
    let mut staging = JointStaging::select_joint(Some(&birth));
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
    assert_eq!(joint.started(), 1, "joint replays on observed birth");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the open use stands");
    assert_eq!((row.active, row.key_join_lost), (1, 0));
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    assert_eq!((joint.started(), joint.completed()), (1, 1));
}

#[test]
fn key_operation_g29_cross_session_destroy() {
    // --- Open use + cross-session destroy: the join is lost. ---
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
    let (started, completed) = (joint.started(), joint.completed());
    let mut destroy = ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0);
    destroy.session = Some(8);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the live use stands");
    assert_eq!(
        (row.active, row.key_join_lost),
        (0, 1),
        "cross-session destroy loses the open join"
    );
    let key = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt")
        .key;
    let object = committed
        .objects
        .iter()
        .find(|row| row.object == key.as_u64())
        .expect("the use's object row stands");
    assert_eq!(
        object.lifetime, "retired",
        "S3 d1: the possibly-shared view retires uncertain, never destroyed"
    );
    assert!(
        committed
            .objects
            .iter()
            .any(|row| row.lifetime == "destroyed"),
        "the cross-session destroy takes effect"
    );
    assert_eq!(
        (joint.started(), joint.completed()),
        (started, completed),
        "S1 records the destroy without inventing an operation"
    );

    // --- Completed history + cross-session destroy: history stands. ---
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let mut destroy = ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0);
    destroy.session = Some(8);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    let committed = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("definite history stands");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 1, 0, 0),
        "a later destroy never rewrites a completed use"
    );
    let key = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt")
        .key;
    let object = committed
        .objects
        .iter()
        .find(|row| row.object == key.as_u64())
        .expect("the use's object row stands");
    assert_eq!(
        object.lifetime, "retired",
        "S3 d1: the possibly-shared view retires uncertain, never destroyed"
    );
    assert!(
        committed
            .objects
            .iter()
            .any(|row| row.lifetime == "destroyed"),
        "the cross-session destroy takes effect"
    );
}

/// G29 (N1b): a failed close changes nothing through Joint. The
/// FUNCTION_FAILED close leaves the session live (S3), its machines
/// live (S1), its key use live (H9) and its object live.
#[test]
fn key_operation_g29_failed_close_changes_nothing() {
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
    assert!(joint.has_live_operations(), "precondition: live machine");
    let close = ShapedS1::shaped("C_CloseSession", CkRv::FUNCTION_FAILED.0, 0, 0);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &close,
    );
    assert!(joint.has_live_operations(), "failed close ends no machine");
    assert_eq!(
        (joint.cancelled(), joint.completed()),
        (0, 0),
        "failed close routes no terminal"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("the live use stands");
    assert_eq!(
        (row.active, row.key_join_lost),
        (1, 0),
        "failed close retires no binding"
    );
    let key = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt")
        .key;
    let object = committed
        .objects
        .iter()
        .find(|row| row.object == key.as_u64())
        .expect("the object row stands");
    assert_eq!(object.lifetime, "live", "failed close destroys nothing");
}

/// G29 (N1b): uncertain concurrent same-session overlap through
/// Joint matches the S1Only twin exactly. Whatever S1 decides for
/// the overlapping second Init, Joint replays it identically —
/// equivalence, never invented S1.
#[test]
fn key_operation_g29_concurrent_overlap_matches_s1only_twin() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let mut twin = EdgeSemantics::default();
    let mut twin_sink = Vec::new();
    // Two overlapping Inits on one session, same key and mechanism.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    for _ in 0..2 {
        let (facts, position) = prepare_call(&mut scene, &mut staging, &init);
        let _ = position;
        let origin = EffectOrigin::from(&facts);
        twin.observe_with_effects(&facts, &origin, &mut twin_sink);
        let seal = scene.seal().expect("quantum seals");
        assert_eq!(seal.prefix.settled().len(), 1);
        use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
        let (outcome, _) = staging.apply_seal(
            &seal,
            &scene.model,
            scene.adapter.ledger_mut(),
            &mut joint,
            &mut keyuse,
            RegistryInstanceId::from_raw(3),
            &mut sink,
            None,
        );
        assert_eq!(outcome, SealApplyOutcome::ReplayedOne);
    }
    assert_s1_equal(&joint, &twin);
    assert_eq!(joint.calls(), 2, "both overlapping calls reduce once");
}

/// G29 (N1b): ambiguous destroy widens uncertainty without inventing
/// destruction. The GENERAL_ERROR cross-session destroy retires
/// (never destroys); definite completed history stands; S1 records
/// the call without inventing an operation.
#[test]
fn key_operation_g29_unknown_scope_widens_without_inventing() {
    // G29 (N1b): unknown token/scope widening through Joint. H8
    // emits SlotScope::Unknown for these shapes; the model must
    // never invent known scope, and an ambiguous cross-session
    // destroy widens the object lifetime (retired) instead of
    // destroying it, while the completed sign history stands.
    use crate::semantics_objects::Lifetime;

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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let mut destroy = ShapedS1::shaped("C_DestroyObject", CkRv::GENERAL_ERROR.0, 0, 0);
    destroy.session = Some(8);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    let projection = scene.model.project();
    assert!(!projection.sessions.is_empty(), "sessions observed");
    assert!(
        projection.sessions.iter().all(|view| !view.scope_known),
        "unknown scope is never invented known"
    );
    assert!(
        projection
            .objects
            .iter()
            .any(|view| matches!(view.lifetime, Lifetime::Retired(_))),
        "ambiguity widens lifetime to retired"
    );
    assert!(
        projection
            .objects
            .iter()
            .all(|view| !matches!(view.lifetime, Lifetime::Destroyed)),
        "never synthesize destruction from failure"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("definite history stands");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 1, 0, 0),
        "ambiguity never rewrites a completed use"
    );
}

#[test]
fn key_operation_g29_ambiguous_close_sweeps_retire_without_destroying() {
    // G29 (N1b): ambiguous creator-close sweeps through Joint. S3
    // (s2s3_creator_close_scope_failed_and_ambiguous_close) pins:
    // GENERAL_ERROR/SESSION_CLOSED/DEVICE_REMOVED closes retire
    // object views and end the session — never destroy. H9 ends the
    // live binding (key_join_lost) without rewriting S1.
    use crate::semantics_objects::{Lifetime, SessionState};

    for rv in [
        CkRv::GENERAL_ERROR.0,
        CkRv::SESSION_CLOSED.0,
        CkRv::DEVICE_REMOVED.0,
    ] {
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let mut joint = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let mut sink = Vec::new();
        for session in [7u64, 8u64] {
            let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
            open.session = Some(session);
            drive_quantum(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &mut sink,
                &open,
            );
        }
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
        assert!(joint.has_live_operations(), "rv {rv:#x}: live machine");
        let close = ShapedS1::shaped("C_CloseSession", rv, 0, 0);
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &close,
        );
        let projection = scene.model.project();
        assert!(
            projection
                .objects
                .iter()
                .any(|view| matches!(view.lifetime, Lifetime::Retired(_))),
            "rv {rv:#x}: ambiguity widens lifetime to retired"
        );
        assert!(
            projection
                .objects
                .iter()
                .all(|view| !matches!(view.lifetime, Lifetime::Destroyed)),
            "rv {rv:#x}: never synthesize destruction from failure"
        );
        assert!(
            projection
                .sessions
                .iter()
                .any(|view| matches!(view.state, SessionState::Ended(_))),
            "rv {rv:#x}: the closed session ends"
        );
        let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
        let row = committed
            .key_operations
            .iter()
            .find(|row| row.category == "sign")
            .expect("rv {rv:#x}: the use row stands");
        assert_eq!(
            (row.active, row.key_join_lost),
            (0, 1),
            "rv {rv:#x}: the ended session ends its binding"
        );
    }
}

#[test]
fn key_operation_g29_ambiguous_destroy_widens_without_destroying() {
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
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let (started, completed) = (joint.started(), joint.completed());
    let mut destroy = ShapedS1::shaped("C_DestroyObject", CkRv::GENERAL_ERROR.0, 0, 0);
    destroy.session = Some(8);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("definite history stands");
    assert_eq!(
        (row.started, row.completed, row.active, row.key_join_lost),
        (1, 1, 0, 0),
        "ambiguity never rewrites a completed use"
    );
    assert!(
        committed
            .objects
            .iter()
            .all(|row| row.lifetime != "destroyed"),
        "never synthesize destruction from failure (S3)"
    );
    assert_eq!(
        (joint.started(), joint.completed()),
        (started, completed),
        "S1 records the call without inventing an operation"
    );
}

/// G29 (N1b): creator close versus accessor view through Joint. The
/// creator session's close destroys its objects (S3) and cancels its
/// live S1 machines; the accessor session's machines stay live and
/// its views retire uncertain (never destroyed).
#[test]
fn key_operation_g29_creator_close_vs_accessor_view() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Open both sessions first (S3 close needs opened sessions).
    for session in [7u64, 8u64] {
        let mut open = ShapedS1::shaped("C_OpenSession", CkRv::OK.0, 0, 0);
        open.session = Some(session);
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &open,
        );
    }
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
    // Creator use on session 7, accessor use of the same key on 8.
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let mut accessor = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    accessor.session = Some(8);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &accessor,
    );
    assert_eq!(joint.started(), 2, "precondition: both machines live");
    let close = ShapedS1::shaped("C_CloseSession", CkRv::OK.0, 0, 0);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &close,
    );
    // S1: the creator session's machine cancels; the accessor's stays
    // live.
    assert_eq!(joint.cancelled(), 1, "creator close cancels its machine");
    assert!(joint.has_live_operations(), "accessor machine stays live");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    // H9: the creator's proved use loses its join (session retired)
    // and its cancelled terminal routes to key_join_lost; the
    // accessor's use stays live on its own live session.
    let creator = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use != "unknown")
        .expect("the creator use stands");
    assert_eq!(
        (creator.active, creator.key_join_lost),
        (0, 1),
        "creator close retires its session's joins"
    );
    let routed = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the cancelled terminal routes once");
    assert_eq!(routed.cancelled, 1);
    let accessor = committed
        .key_operations
        .iter()
        .find(|row| row.category == "sign" && row.metadata_at_use == "unknown")
        .expect("the accessor use stands");
    // DEMO-4: the accessor's first-observed view rows per-key, so
    // its retirement closes the join exactly like a labelled key
    // (key_join_lost); its S1 machine stays live (asserted above).
    // Previously the use sat in the metadata_unknown summary, whose
    // associations keep their S1 active until the terminal.
    assert_eq!(
        (accessor.active, accessor.key_join_lost),
        (0, 1),
        "accessor view retirement closes its join"
    );
}
