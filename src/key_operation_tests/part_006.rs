/// Message units: updates, finals and cross-session calls with no
/// live context orphan — even though a labelled key exists, nothing
/// binds it, and neither proved nor unknown rows appear.
#[test]
fn key_operation_message_missing_context_invents_no_keys() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    drive_message_grounding(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
    );
    assert_eq!(
        scene.model.project().objects.len(),
        1,
        "non-vacuous: a key exists that nothing may bind"
    );

    let wrong_session = ShapedS1 {
        session: Some(SESSION + 100),
        ..ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture())
    };
    // Only spellings the Joint attestation fixture admits; sibling
    // categories pin at the S1Only-direct seam below.
    let missing = [
        ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped(
            "C_MessageSignFinal",
            CkRv::FUNCTION_FAILED.0,
            0,
            op_capture(),
        ),
        ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture()),
        wrong_session,
    ];
    for call in &missing {
        let before = joint_sink.len();
        drive_message_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut joint_sink,
            &mut direct,
            &mut direct_sink,
            call,
        );
        assert_eq!(joint_sink.len(), before, "{} joins no context", call.name);
    }
    // A cancel naming the message operation is inert with no live
    // context: no terminal, no orphan, no row.
    let cancel = ShapedS1 {
        flags: 0x0000_0008,
        ..ShapedS1::shaped("C_SessionCancel", CkRv::OK.0, 0, 0)
    };
    let before = joint_sink.len();
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &cancel,
    );
    assert_eq!(
        joint_sink.len(),
        before,
        "cancel on a missing context is inert"
    );
    assert_eq!(
        (joint.started(), joint.completed(), joint.orphans()),
        (0, 0, 6)
    );
    assert!(keyuse.aggregates().is_empty());
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Populated, "none")
    );
    assert!(
        committed.key_operations.is_empty(),
        "no context started, no proved rows: {:?}",
        committed.key_operations
    );
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no context started, no unknown rows either: {:?}",
        committed.unknown_key_operations
    );
}

/// Message units: a competing init replaces the shared context —
/// the old terminal emits before the new start, both bind the same
/// qualified key, and no third key is invented. A context is
/// per-session: another session's update joins nothing.
#[test]
fn key_operation_message_competing_init_replaces_without_new_keys() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    drive_message_grounding(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
    );
    let first = ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &first,
    );
    let (id1, _, _, _) = started(joint_sink.last().expect("first init starts"));
    let key1 = match joint_sink.last() {
        Some(OperationEffect::Started {
            key_receipt: Some(receipt),
            ..
        }) => receipt.key,
        other => panic!("first init binds a receipt, got {other:?}"),
    };

    // The competing init ends the shared context cancelled, then
    // starts its own — in that order, on the same key.
    let second = ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &second,
    );
    let tail = &joint_sink[joint_sink.len() - 2..];
    let (end_id, end_category, end_outcome, _) = ended(&tail[0]);
    assert_eq!(
        (end_id, end_category, end_outcome),
        (id1, "message_sign", OperationOutcome::Cancelled)
    );
    let (id2, start_category, _, _) = started(&tail[1]);
    assert_eq!(start_category, "message_sign");
    assert_ne!(id1, id2, "the replacement is a new context");
    let receipt2 = match &tail[1] {
        OperationEffect::Started {
            key_receipt: Some(receipt),
            ..
        } => *receipt,
        other => panic!("replacement binds its own receipt, got {other:?}"),
    };
    assert_eq!(receipt2.role, KeyRole::OperationKey);
    assert_eq!(receipt2.key, key1, "same qualified key, no third key");

    // Another session's update joins nothing: contexts are per-session.
    let foreign = ShapedS1 {
        session: Some(SESSION + 100),
        ..ShapedS1::shaped("C_SignMessage", CkRv::OK.0, 0, op_capture())
    };
    let before = joint_sink.len();
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &foreign,
    );
    assert_eq!(
        joint_sink.len(),
        before,
        "a foreign-session update joins nothing"
    );

    let terminal = ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &terminal,
    );
    let (end_id, _, outcome, _) = ended(joint_sink.last().expect("final ends the context"));
    assert_eq!((end_id, outcome), (id2, OperationOutcome::Completed));
    assert_eq!(
        (
            joint.started(),
            joint.completed(),
            joint.cancelled(),
            joint.orphans()
        ),
        (2, 1, 1, 1)
    );

    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(keyuse.aggregates().len(), 1, "one shared-key bucket");
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("the shared-key bucket");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!(
        (row.started, row.completed, row.cancelled, row.active),
        (2, 1, 1, 0)
    );
    assert!(
        committed.unknown_key_operations.is_empty(),
        "no unknown rows: {:?}",
        committed.unknown_key_operations
    );
}

/// Message units: a cancel naming another operation leaves the
/// context live; a cancel naming the message operation ends it
/// cancelled — and the cancel itself invents no keys.
#[test]
fn key_operation_message_cancel_ends_context_without_new_keys() {
    // Mirrors src/semantics.rs (its CKF_* vocabulary is private there).
    const CKF_SIGN: u64 = 0x0000_0800;
    const CKF_MESSAGE_SIGN: u64 = 0x0000_0008;

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut joint_sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    drive_message_grounding(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
    );
    let init = ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &init,
    );
    let (id, _, _, _) = started(joint_sink.last().expect("init starts the context"));

    // A cancel naming another operation leaves the context live.
    let wrong = ShapedS1 {
        flags: CKF_SIGN,
        ..ShapedS1::shaped("C_SessionCancel", CkRv::OK.0, 0, 0)
    };
    let before = joint_sink.len();
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &wrong,
    );
    assert_eq!(
        joint_sink.len(),
        before,
        "a foreign-flag cancel ends nothing"
    );
    assert!(joint.has_live_operations());

    // A cancel naming the message operation ends it cancelled.
    let cancel = ShapedS1 {
        flags: CKF_MESSAGE_SIGN,
        ..ShapedS1::shaped("C_SessionCancel", CkRv::OK.0, 0, 0)
    };
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &cancel,
    );
    let (end_id, category, outcome, _) = ended(joint_sink.last().expect("cancel ends the context"));
    assert_eq!(
        (end_id, category, outcome),
        (id, "message_sign", OperationOutcome::Cancelled)
    );
    assert_eq!((joint.started(), joint.cancelled()), (1, 1));

    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(keyuse.aggregates().len(), 1);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.category == "message_sign")
        .expect("the cancelled proved context");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!((row.cancelled, row.completed, row.active), (1, 0, 0));
    assert!(
        committed.unknown_key_operations.is_empty(),
        "the cancel invents no keys: {:?}",
        committed.unknown_key_operations
    );
}

/// Message units: a context the model cannot bind rows unknown-key
/// with reason `unbound` — and the unknown row still counts
/// `message_contexts`, one completion per context. The S1Only-direct
/// twin rows the same unknown unit without object proof.
#[test]
fn key_operation_message_unbound_context_rows_message_contexts() {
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

    // Unreadable input: the model explicitly leaves the join
    // unresolved, so the context starts receipt-less.
    let unreadable = ShapedS1 {
        input0: Some((0, 2)),
        ..ShapedS1::shaped("C_MessageSignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let (facts, _) = prepare_call(&mut scene, &mut staging, &unreadable);
    let success = scene.seal().expect("quantum seals");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Unresolved { .. }
        )),
        "the model explicitly leaves the join unresolved"
    );
    assert!(
        success.effects.effects.iter().all(|effect| !matches!(
            effect,
            crate::semantics_objects::ObjectEffect::Referenced { .. }
        )),
        "no reference to associate"
    );
    let (outcome, _) = staging.apply_seal(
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
    let origin = EffectOrigin::from(&facts);
    direct.observe_with_effects(&facts, &origin, &mut direct_sink);
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_s1_equal(&joint, &direct);
    let (id, category, _, _) = started(joint_sink.last().expect("init starts the context"));
    assert_eq!(category, "message_sign");
    assert!(
        matches!(
            joint_sink.last(),
            Some(OperationEffect::Started {
                key_receipt: None,
                ..
            })
        ),
        "the context started receipt-less"
    );

    // Updates retain and the final completes — all without a key.
    for name in ["C_SignMessage", "C_SignMessage"] {
        let update = ShapedS1::shaped(name, CkRv::OK.0, 0, op_capture());
        let before = joint_sink.len();
        drive_message_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut joint_sink,
            &mut direct,
            &mut direct_sink,
            &update,
        );
        assert_eq!(joint_sink.len(), before, "{name} retains the context");
    }
    let terminal = ShapedS1::shaped("C_MessageSignFinal", CkRv::OK.0, 0, op_capture());
    drive_message_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut joint_sink,
        &mut direct,
        &mut direct_sink,
        &terminal,
    );
    let (end_id, _, outcome, _) = ended(joint_sink.last().expect("final ends the context"));
    assert_eq!((end_id, outcome), (id, OperationOutcome::Completed));

    assert!(keyuse.aggregates().is_empty(), "no key bound");
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "message_sign" && row.reason == "unbound")
        .expect("the keyless context rows unknown-key");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!((row.completed, row.active), (1, 0));

    // S1Only-direct twin: no object proof, same unknown row and unit.
    let mut s1only = EdgeSemantics::default();
    let mut s1only_sink = Vec::new();
    let mut s1only_keyuse = KeyUseReducer::new();
    let mut assoc_ledger = StagingLedger::new();
    let c = init("C_MessageSignInit", 7, RSA_PKCS, 100);
    feed(&mut s1only, &mut s1only_sink, &c);
    let c = op("C_SignMessage", 7, 200);
    feed(&mut s1only, &mut s1only_sink, &c);
    let c = op("C_MessageSignFinal", 7, 300);
    feed(&mut s1only, &mut s1only_sink, &c);
    for effect in &s1only_sink {
        s1only_keyuse.observe_effect_from_stage(
            instance,
            effect,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    }
    assert!(s1only_keyuse.aggregates().is_empty());
    let s1only_staging = JointStaging::select_s1_only();
    let twin = crate::key_operation_projection::producer::commit_with_journal_linked(
        1,
        &[&s1only_staging],
        &scene.model.project(),
        &s1only_keyuse,
        &crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default(),
        true,
    );
    // Ruled contract: retained rows with no live Joint feed report
    // partial with the named live_joint_feed_absent reason, never
    // unavailable (owner "data always" + "partial, never stop").
    assert_eq!(
        (twin.status, twin.reason),
        (ObsStatus::Partial, "live_joint_feed_absent")
    );
    let row = twin
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "message_sign" && row.reason == "unbound")
        .expect("the S1Only twin rows the same unknown unit");
    assert_eq!(row.unit, "message_contexts");
    assert_eq!((row.completed, row.active), (1, 0));
}

/// Message units at the S1Only-direct seam: every message category's
/// init/update/cancel flow counts `message_contexts` through the real
/// reducer and projection, and each category's cancel flag selects
/// exactly its own context. (The Joint attestation fixture admits
/// only the message_sign spellings, so the sibling categories and
/// update spellings pin here, where no H3 admission is needed — the
/// same S1Only path fallback feeds reduce.)
#[test]
fn key_operation_message_all_categories_count_contexts_direct() {
    // Mirrors src/semantics.rs (its CKF_* vocabulary is private there).
    let matrix = [
        (
            "C_MessageEncryptInit",
            "C_EncryptMessage",
            0x0000_0002u64,
            AES_GCM,
            "message_encrypt",
        ),
        (
            "C_MessageDecryptInit",
            "C_DecryptMessage",
            0x0000_0004u64,
            AES_GCM,
            "message_decrypt",
        ),
        (
            "C_MessageSignInit",
            "C_SignMessageBegin",
            0x0000_0008u64,
            RSA_PKCS,
            "message_sign",
        ),
        (
            "C_MessageVerifyInit",
            "C_VerifyMessageNext",
            0x0000_0010u64,
            RSA_PKCS,
            "message_verify",
        ),
    ];
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut assoc_ledger = StagingLedger::new();
    let mut s1only = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut keyuse = KeyUseReducer::new();

    let mut ts = 100u64;
    for (init_fn, update_fn, flag, mechanism, category) in &matrix {
        let c = init(init_fn, 7, *mechanism, ts);
        ts += 100;
        let effects = feed(&mut s1only, &mut sink, &c);
        assert_eq!(effects.len(), 1, "{init_fn} starts its context");
        let (id, started_category, _, _) = started(&effects[0]);
        assert_eq!(started_category, *category);

        let c = op(update_fn, 7, ts);
        ts += 100;
        let effects = feed(&mut s1only, &mut sink, &c);
        assert!(effects.is_empty(), "{update_fn} retains the context");

        let mut c = call("C_SessionCancel", 7, CkRv::OK.0, ts);
        ts += 100;
        c.flags = *flag;
        let effects = feed(&mut s1only, &mut sink, &c);
        assert_eq!(effects.len(), 1, "the matching flag ends the context");
        let (end_id, end_category, outcome, _) = ended(&effects[0]);
        assert_eq!(
            (end_id, end_category, outcome),
            (id, *category, OperationOutcome::Cancelled)
        );
    }
    // One sibling completion, so `completed` units pin beyond cancel.
    let c = init("C_MessageVerifyInit", 7, RSA_PKCS, ts);
    let effects = feed(&mut s1only, &mut sink, &c);
    assert_eq!(effects.len(), 1);
    let c = op("C_VerifyMessage", 7, ts + 100);
    assert!(feed(&mut s1only, &mut sink, &c).is_empty());
    let c = op("C_MessageVerifyFinal", 7, ts + 200);
    let effects = feed(&mut s1only, &mut sink, &c);
    assert_eq!(effects.len(), 1);
    assert_eq!(ended(&effects[0]).2, OperationOutcome::Completed);

    assert!(
        sink.iter()
            .all(|effect| !matches!(effect, OperationEffect::DirectCompleted { .. })),
        "message flows never complete direct"
    );
    for effect in &sink {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    assert!(keyuse.aggregates().is_empty(), "no key bound");
    let scene = JointScene::new();
    let s1only_staging = JointStaging::select_s1_only();
    let committed = crate::key_operation_projection::producer::commit_with_journal_linked(
        1,
        &[&s1only_staging],
        &scene.model.project(),
        &keyuse,
        &crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default(),
        true,
    );
    // Ruled contract: retained rows with no live Joint feed report
    // partial with the named live_joint_feed_absent reason, never
    // unavailable (owner "data always" + "partial, never stop").
    assert_eq!(
        (committed.status, committed.reason),
        (ObsStatus::Partial, "live_joint_feed_absent")
    );
    for (_, _, _, _, category) in &matrix {
        let row = committed
            .unknown_key_operations
            .iter()
            .find(|row| row.category == *category && row.reason == "unbound")
            .expect("every message category rows its unit");
        assert_eq!(row.unit, "message_contexts");
        let completed = u64::from(*category == "message_verify");
        assert_eq!(
            (row.completed, row.cancelled, row.active),
            (completed, 1, 0),
            "{category}: one terminal per context"
        );
    }
}

// ==================== Checkbox 3: key receipts and rows ====================

use crate::semantics_edge::KeyRole;
use crate::semantics_key_use::KeyUseReducer;

/// Drive one Joint quantum to completion: prepare + seal + apply.
/// Returns the admitted payload, its H0 position and the seal.
fn drive_quantum(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    reducer: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    sink: &mut Vec<OperationEffect>,
    call: &ShapedS1,
) -> (SemanticCall, u64) {
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let (facts, position) = prepare_call(scene, staging, call);
    let success = scene.seal().expect("quantum seals");
    assert_eq!(success.prefix.settled().len(), 1, "{}", call.name);
    let (outcome, refused) = staging.apply_seal(
        &success,
        &scene.model,
        scene.adapter.ledger_mut(),
        reducer,
        keyuse,
        instance,
        sink,
        None,
    );
    assert_eq!(outcome, SealApplyOutcome::ReplayedOne, "{}", call.name);
    assert_eq!(refused, 0);
    (facts, position)
}

/// The GET answers that pin a created key to `rsa_2048`: class,
/// key type and modulus bits.
const RSA_2048_CELLS: [(u8, u8, u16); 3] =
    [(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)];

/// One scene with its one Joint feed: the arguments every quantum takes.
struct JointRun {
    scene: JointScene,
    bootstrap: BootstrapReceipt,
    staging: JointStaging,
    joint: EdgeSemantics,
    keyuse: KeyUseReducer,
    sink: Vec<OperationEffect>,
}

impl JointRun {
    fn new() -> Self {
        let scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        Self {
            staging: JointStaging::select_joint(Some(&bootstrap)),
            bootstrap,
            scene,
            joint: EdgeSemantics::default(),
            keyuse: KeyUseReducer::new(),
            sink: Vec::new(),
        }
    }

    fn drive(&mut self, call: &ShapedS1) -> (SemanticCall, u64) {
        drive_quantum(
            &mut self.scene,
            &mut self.staging,
            &mut self.joint,
            &mut self.keyuse,
            &mut self.sink,
            call,
        )
    }

    /// Admit and stage a call without sealing it.
    fn prepare(&mut self, call: &ShapedS1) -> (SemanticCall, u64) {
        prepare_call(&mut self.scene, &mut self.staging, call)
    }

    /// The failure the adapter scripts for this receipt, with the void
    /// fence recorded at one.
    fn fenced_failure(&mut self, gap: JournalGap) -> SealFailure {
        let mut failure = self.scene.adapter.scripted_failure(
            gap,
            &self.bootstrap,
            crate::semantics_objects::ObjectEffects::default(),
        );
        failure.fence = Some(1);
        failure
    }

    /// Hand a failure to the staging, which has a clean H3 answer to
    /// ask for: the path that ends the Joint feed or falls it back.
    fn apply_failure(
        &mut self,
        failure: &SealFailure,
    ) -> (crate::semantics_key_use::FailureApplyOutcome, u64) {
        let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
        self.staging.apply_algorithm_failure_for_test(
            failure,
            &mut h3,
            &self.scene.model,
            self.scene.adapter.ledger_mut(),
            &mut self.joint,
            &mut self.keyuse,
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3),
            &mut self.sink,
            None,
        )
    }

    /// Create a key object and learn its metadata from one GET.
    fn create_and_query(&mut self, cells: &[(u8, u8, u16)]) {
        self.drive(&ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0));
        self.drive(&ShapedS1 {
            getattr_cells: cells.to_vec(),
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        });
    }
}

/// The receipt of a second birth of the same proof, observed at attach
/// with its cut at `cut`.
fn reattached_receipt(bootstrap: &BootstrapReceipt, cut: u64) -> BootstrapReceipt {
    BootstrapReceipt::scripted(
        bootstrap.proof(),
        BirthKind::AttachObserved,
        cut,
        bootstrap.closure_generation(),
    )
}

/// Feed one admitted call to the S1Only direct twin.
fn observe_direct(
    direct: &mut EdgeSemantics,
    sink: &mut Vec<OperationEffect>,
    facts: &SemanticCall,
) {
    let origin = EffectOrigin::from(facts);
    direct.observe_with_effects(facts, &origin, sink);
}

/// G11/H9-§1: Joint async flows through the carve-out: the PENDING
/// Init stages and seals (queuing S1-side), while the completion —
/// H8-negative-only, un-ingestable without tainting the image —
/// refuses staging and reduces S1Only-direct. Both feeds agree on
/// S1; the async-started machine rows unknown-key (its inputs never
/// join in the model), with explicit evidence.
#[test]
fn key_operation_joint_async_pending_then_direct_completion() {
    let mut assoc_ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut joint_sink = Vec::new();
    let mut direct = EdgeSemantics::default();
    let mut direct_sink = Vec::new();

    // The PENDING Init is modelable: attest, stage, seal, replay,
    // queue — on both feeds.
    let pending = ShapedS1::shaped("C_SignInit", CkRv::PENDING.0, RSA_PKCS, init_capture());
    let (facts, _) = prepare_call(&mut scene, &mut staging, &pending);
    let success = scene.seal().expect("pending quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
    let (outcome, _) = staging.apply_seal(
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
    let origin = EffectOrigin::from(&facts);
    direct.observe_with_effects(&facts, &origin, &mut direct_sink);
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_s1_equal(&joint, &direct);
    assert_eq!(
        (joint.started(), joint.completed()),
        (0, 0),
        "queued, not started"
    );

    // The completion cannot stage (frozen negative-only table), so
    // the driver reduces it S1Only-direct on both feeds.
    let target = crate::kinds::function_id("C_SignInit").unwrap();
    let mut complete = SemanticCall {
        function: "C_AsyncComplete".into(),
        session: SESSION,
        target_function: target,
        capture: op_capture(),
        ts_ns: 999,
        ..SemanticCall::default()
    };
    complete.rv = CkRv::OK.0;
    let origin = EffectOrigin::from(&complete);
    assert_eq!(
        staging.stage(
            complete.clone(),
            origin.clone(),
            999,
            scene.adapter.ledger_mut()
        ),
        Err(StagingRefusal::Unsealable)
    );
    let effects_before = joint_sink.len();
    joint.observe_with_effects(&complete, &origin, &mut joint_sink);
    // The direct carve-out has no tee: the driver feeds the new
    // effects to the key-use reducer itself.
    for effect in &joint_sink[effects_before..] {
        keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
    }
    direct.observe_with_effects(&complete, &origin, &mut direct_sink);
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_s1_equal(&joint, &direct);
    assert_eq!(joint.started(), 1, "the completion starts the machine");
    let (_, _, _, corigin) = started(joint_sink.last().unwrap());
    assert_eq!(corigin.function, "C_SignInit", "original call identity");

    // The Sign completes the async-started machine on both feeds;
    // its row is unknown-key with explicit evidence.
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, _) = prepare_call(&mut scene, &mut staging, &sign);
    let success = scene.seal().expect("terminal quantum seals");
    let (outcome, _) = staging.apply_seal(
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
    let origin = EffectOrigin::from(&facts);
    direct.observe_with_effects(&facts, &origin, &mut direct_sink);
    assert_eq!(strip_receipts(&joint_sink), direct_sink);
    assert_eq!((joint.started(), joint.completed()), (1, 1));
    assert!(
        keyuse.aggregates().is_empty(),
        "async start binds no receipt"
    );
    assert_eq!(keyuse.evidence().unknown_key_rows, 1);
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let row = committed
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("async completion rows unknown-key");
    assert_eq!((row.completed, row.active), (1, 0));
}
