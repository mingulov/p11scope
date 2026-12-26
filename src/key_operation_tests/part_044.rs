/// Off-mode drops lengths on the direct path too: wrap and unwrap
/// directs infer families with the flag off while every size reads
/// unknown with zero size completions.
#[test]
fn keymeta_flag_off_drops_direct_lengths() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes(false);
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x0001),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(256)),
        None,
    )
    .expect("wrap completes");
    let unwrapping = KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
    ctx.direct(
        "C_UnwrapKey",
        7,
        Some(0x0001),
        &[unwrapping],
        200,
        Some(LengthOutcome::Value(256)),
        None,
    )
    .expect("unwrap completes");
    for (category, role, family) in [
        ("wrap", "wrapping_key", KeyFamily::Rsa),
        ("unwrap", "unwrapping_key", KeyFamily::Rsa),
    ] {
        let inferred = ctx
            .inference(ids[0].as_u64(), category, role, "unknown")
            .unwrap_or_else(|| panic!("the {category} row infers"));
        assert_eq!(inferred.family.value, Some(family));
        assert_eq!(inferred.size.status, InferredStatus::Unknown);
        assert_eq!(
            inferred.size.reason,
            Some(crate::keymeta::REASON_SIZE_INFERENCE_OFF)
        );
        assert_eq!(inferred.size.completions, 0);
    }
}

/// A BPF-unavailable trailer names its reason and counts once.
#[test]
fn keymeta_unavailable_trailer_names_reason() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Unavailable),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_LENGTH_UNAVAILABLE)
    );
    assert_eq!(inferred.size.completions, 1);
}

/// Established/size compatibility: a contradicting size conflicts
/// beside the standing label; consistent pairs stay quiet.
#[test]
fn keymeta_established_size_compat() {
    // RSA-1024 established + RSA-2048 inferred: conflicting.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_SignInit",
        0,
        KeyRole::OperationKey,
        Some(KeyLabel::Rsa { modulus_bits: 1024 }),
    );
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "rsa_1024")
        .expect("the established row infers");
    assert_eq!(inferred.size.status, InferredStatus::Conflicting);
    // Non-standard established + matching bytes: compatible.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_SignInit",
        0,
        KeyRole::OperationKey,
        Some(KeyLabel::Rsa { modulus_bits: 2041 }),
    );
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(256)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "rsa_other")
        .expect("the established row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
}

/// The per-operation corroboration slot: a retained too-small
/// stashes without emitting; the terminal carries both values.
#[test]
fn keymeta_edge_corroboration_slot() {
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let c = init("C_SignInit", 7, 0x0001, 100);
    let origin = EffectOrigin::from(&c);
    edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("joint replay");
    let mut c = op("C_Sign", 7, 200);
    c.rv = CkRv::BUFFER_TOO_SMALL.0;
    let origin = EffectOrigin::from(&c);
    let before = sink.len();
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(64)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    assert_eq!(sink.len(), before, "too-small retains without emitting");
    let c = op("C_Sign", 7, 300);
    let origin = EffectOrigin::from(&c);
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(64)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    match sink.last().expect("terminal emits") {
        OperationEffect::Ended {
            outcome,
            length,
            corroboration,
            ..
        } => {
            assert_eq!(*outcome, OperationOutcome::Completed);
            assert_eq!(*length, Some(LengthOutcome::Value(64)));
            assert_eq!(*corroboration, Some(64));
        }
        other => panic!("expected Ended, got {other:?}"),
    }
}

/// Query values drop on arrival: a retained NULL-buffer OK stashes
/// nothing, and the terminal carries no corroboration.
#[test]
fn keymeta_edge_query_value_drops() {
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let c = init("C_SignInit", 7, 0x0001, 100);
    let origin = EffectOrigin::from(&c);
    edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("joint replay");
    let mut c = op("C_Sign", 7, 200);
    c.capture = query_capture();
    let origin = EffectOrigin::from(&c);
    let before = sink.len();
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(999)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    assert_eq!(sink.len(), before, "query retains without emitting");
    let c = op("C_Sign", 7, 300);
    let origin = EffectOrigin::from(&c);
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(64)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    match sink.last().expect("terminal emits") {
        OperationEffect::Ended {
            length,
            corroboration,
            ..
        } => {
            assert_eq!(*length, Some(LengthOutcome::Value(64)));
            assert_eq!(*corroboration, None, "the query value never stored");
        }
        other => panic!("expected Ended, got {other:?}"),
    }
}

/// Failed terminals carry no length (K2): a rejected input length is
/// ambiguous evidence.
#[test]
fn keymeta_edge_failed_terminal_carries_no_length() {
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let c = init("C_VerifyInit", 7, 0x1044, 100);
    let origin = EffectOrigin::from(&c);
    edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("joint replay");
    let mut c = op("C_Verify", 7, 200);
    c.rv = CkRv::SIGNATURE_INVALID.0;
    let origin = EffectOrigin::from(&c);
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(64)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    match sink.last().expect("terminal emits") {
        OperationEffect::Ended {
            outcome,
            length,
            corroboration,
            ..
        } => {
            assert_eq!(*outcome, OperationOutcome::Failed);
            assert_eq!(*length, None);
            assert_eq!(*corroboration, None);
        }
        other => panic!("expected Ended, got {other:?}"),
    }
}

/// Directs carry the terminal length and the seal's fresh view
/// through; a too-small direct emits nothing at all.
#[test]
fn keymeta_edge_direct_carries_completion() {
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    let mut c = call("C_WrapKey", 7, CkRv::OK.0, 100);
    c.mechanism = 0x0001;
    c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    let origin = EffectOrigin::from(&c);
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(256)),
            fresh_view: Some(999),
        },
        false,
        &mut sink,
    )
    .expect("replay");
    match sink.last().expect("direct emits") {
        OperationEffect::DirectCompleted {
            length, fresh_view, ..
        } => {
            assert_eq!(*length, Some(LengthOutcome::Value(256)));
            assert_eq!(*fresh_view, Some(999));
        }
        other => panic!("expected DirectCompleted, got {other:?}"),
    }
    let mut c = call("C_WrapKey", 7, CkRv::BUFFER_TOO_SMALL.0, 200);
    c.mechanism = 0x0001;
    c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    let origin = EffectOrigin::from(&c);
    let before = sink.len();
    edge.observe_joint_with_resources(
        &c,
        &origin,
        &[],
        &CompletionEvidence {
            length: Some(LengthOutcome::Value(256)),
            fresh_view: None,
        },
        false,
        &mut sink,
    )
    .expect("replay");
    assert_eq!(sink.len(), before, "a too-small direct emits nothing");
}

/// Direct length queries emit nothing at the edge (§5.4): a
/// NULL-output OK wrap/encapsulate is a length query, not a
/// completion — the over-estimate query length and the seal's fresh
/// view both drop with the query, so no terminal and no operation.
#[test]
fn keymeta_edge_direct_query_emits_nothing() {
    for name in ["C_WrapKey", "C_EncapsulateKey", "C_WrapKeyAuthenticated"] {
        let mut edge = EdgeSemantics::default();
        let mut sink = Vec::new();
        let mut c = call(name, 7, CkRv::OK.0, 100);
        c.mechanism = 0x0001;
        c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NULL;
        let origin = EffectOrigin::from(&c);
        edge.observe_joint_with_resources(
            &c,
            &origin,
            &[],
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(256)),
                fresh_view: Some(999),
            },
            false,
            &mut sink,
        )
        .expect("replay");
        assert!(
            sink.is_empty(),
            "{name}: the query emits no terminal (fresh view rides nowhere)"
        );
        assert_eq!(
            (edge.started(), edge.completed()),
            (0, 0),
            "{name}: the query counts no operation"
        );
    }
}

/// A direct wrap query opens no row at the reducer seam: through the
/// real edge the query emits nothing, so the wrapping key gains no
/// row at all (neither family nor size), like a retained multipart
/// query.
#[test]
fn keymeta_direct_query_opens_no_row() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    let mut c = call("C_WrapKey", 7, CkRv::OK.0, 100);
    c.mechanism = 0x0001;
    c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NULL;
    let origin = EffectOrigin::from(&c);
    let before = ctx.sink.len();
    ctx.edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[wrapping, wrapped],
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(256)),
                fresh_view: None,
            },
            false,
            &mut ctx.sink,
        )
        .expect("replay");
    assert_eq!(ctx.sink.len(), before, "the query emits nothing");
    assert!(
        ctx.inference(ids[0].as_u64(), "wrap", "wrapping_key", "unknown")
            .is_none(),
        "the query opens no wrapping row"
    );
    assert!(
        ctx.inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
            .is_none(),
        "the query opens no wrapped row"
    );
}

/// Without a length trailer the seal carries no length into the
/// settled call (never a guess): a base-form END settles with
/// `length: None`. See keymeta_seal_carries_length_trailer for the
/// 648-byte validated-trailer twin.
#[test]
fn keymeta_seal_carries_no_length_without_capture() {
    use p11scope_ebpf_common::object_journal::JournalRecord;
    let mut scene = JointScene::new();
    let fid = function_id("C_Sign");
    let begin = begin_bytes(1, 1, fid, 0);
    let mut full = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    full[24 + 108..24 + 112].copy_from_slice(&fid.to_le_bytes());
    let record = decode_journal_record(&full, &scene.descriptors).expect("END decodes");
    let JournalRecord::End(end) = record else {
        panic!("END input");
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_Sign", end.payload_base().event);
    scene.adapter.attest_key(&admitted).expect("call attests");
    scene.ingest(&begin);
    scene.ingest(&full);
    let success = scene.seal().expect("quantum seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(
        success.prefix.settled()[0].length,
        None,
        "a base-form END settles with no length"
    );
}

/// Seal what the scene ingested under `receipt` and deliver it to the feed
/// as one batch, the way the frame does.
fn deliver_batch(
    scene: &mut JointScene,
    staging: &mut JointStaging,
    joint: &mut EdgeSemantics,
    keyuse: &mut KeyUseReducer,
    receipt: &BootstrapReceipt,
    epoch: u64,
) -> crate::semantics_key_use::SealBatchProgress {
    scene.install_closure();
    let audit = JournalAuditReceipt::scripted(
        epoch,
        epoch,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.fixture.h0_allocated_below() - 1),
        scene.fixture.attachment().generation(),
    );
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(receipt));
    let seal = scene
        .adapter
        .seal_for_batch_for_test(
            &mut scene.model,
            &audit,
            receipt,
            &mut births,
            &SteadyFaultCell(epoch),
        )
        .expect("the batch seals");
    let mut sink: Vec<OperationEffect> = Vec::new();
    let mut remaining = 1024;
    let (progress, _) = seal.with_batch_for_test(|batch| {
        staging.apply_seal_batch(
            batch,
            &scene.model,
            scene.adapter.ledger_mut(),
            joint,
            keyuse,
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3),
            &mut sink,
            None,
            &mut remaining,
        )
    });
    progress
}

/// A call the journal never saw begin may have changed a handle, so the uses
/// behind it have no key and the history ends. That doubt ends with it: the
/// history a new birth starts names the keys it sees.
#[test]
fn a_doubt_about_a_handle_ends_with_its_own_history() {
    use crate::semantics_key_use::SealBatchProgress;

    const OLD_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const NEW_KEY: u64 = 0xB2B2_B2B2_B2B2_B2B2;
    let create = |key| ShapedS1 {
        session: Some(7),
        result: Some(key),
        ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
    };
    let sign = |key| ShapedS1 {
        session: Some(7),
        input0: Some((key, 1)),
        ..ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let named_uses = |keyuse: &KeyUseReducer| -> u64 {
        keyuse.aggregates().values().map(|row| row.started).sum()
    };
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();

    prepare_call(&mut scene, &mut staging, &create(OLD_KEY));
    prepare_call(&mut scene, &mut staging, &sign(OLD_KEY));
    let progress = deliver_batch(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &bootstrap,
        7,
    );
    assert!(
        matches!(progress, SealBatchProgress::Complete { .. }),
        "{progress:?}"
    );
    assert_eq!(named_uses(&keyuse), 1, "a use in a whole history");

    // Only its return was seen.
    let destroy = ShapedS1 {
        session: Some(7),
        input0: Some((OLD_KEY, 1)),
        ..ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0)
    };
    attest_and_stage(&mut scene, &mut staging, &destroy);
    prepare_call(&mut scene, &mut staging, &sign(OLD_KEY));
    let progress = deliver_batch(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &bootstrap,
        7,
    );
    assert!(
        matches!(progress, SealBatchProgress::Ended { .. }),
        "{progress:?}"
    );
    let end = staging.take_unfenced_end().expect("the history ended");
    let doubt = end.doubt.expect("by the unknown call");
    assert_eq!((doubt.function.as_str(), doubt.calls), ("C_DestroyObject", 2));
    assert_eq!(named_uses(&keyuse), 1, "no key behind the unknown call");
    assert_eq!(staging.mode(), FeedMode::S1Only);

    // The old history dies with a call of a program image that is gone, and
    // the next call starts its successor.
    let getattr = crate::kinds::function_id("C_GetAttributeValue").unwrap();
    let last = scene
        .fixture
        .admit_session_function(SESSION, "C_GetAttributeValue");
    scene.adapter.attest_key(&last).expect("call attests");
    let last = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&last);
    scene.ingest_ordinary(ordinary_for(&last, CkRv::SESSION_HANDLE_INVALID.0));
    let reason = p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    scene.ingest(&abandon_bytes(9, 1, reason, (COOKIE, EXEC)));
    let fence = scene
        .seal_with_fault_before(6, 7, 8)
        .expect_err("the old history is refused")
        .fence
        .expect("and fenced");
    let (admitted, _, proof) = ingest_and_attest(&mut scene, &create(NEW_KEY));
    assert_ne!(proof, scene.proof, "a successor");
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.fixture.attachment().generation(),
    );
    let fresh = BootstrapReceipt::attest(&scene.adapter, &grant).expect("the birth attests");
    assert!(staging.reselect_joint(&fresh), "the new history starts");
    stage_admitted(&mut scene, &mut staging, &admitted);
    prepare_call(&mut scene, &mut staging, &sign(NEW_KEY));
    let progress = deliver_batch(&mut scene, &mut staging, &mut joint, &mut keyuse, &fresh, 8);
    assert_eq!(
        named_uses(&keyuse),
        2,
        "a use in the new history has its key: {progress:?}"
    );
    assert!(
        matches!(progress, SealBatchProgress::Complete { .. }),
        "{progress:?}"
    );
    assert_eq!(staging.mode(), FeedMode::Joint, "the new history goes on");
}
