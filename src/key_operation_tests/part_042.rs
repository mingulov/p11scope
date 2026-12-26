
/// A later valued terminal flips `unsupported` to `inferred` with
/// the new value. The zero vehicle is the S-path zero word (an OK
/// trailer with a zero value classifies outside the admission
/// bound); the subset vehicle is an unmapped legacy cipher ahead of
/// an RSA value.
#[test]
fn keymeta_unsupported_flips_to_inferred_on_valued_terminal() {
    let rsa_2048 = SizeDetail::Rsa {
        size_class: Some(2048),
        modulus_bytes: 256,
    };
    // S-path zero word first, then a standard RSA value.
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
        Some(LengthOutcome::Value(0)),
        None,
    );
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 300);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        400,
        Some(LengthOutcome::Value(256)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.reason, None);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&rsa_2048)
    );
    assert_eq!(inferred.size.completions, 2);
    // Unmapped subset first, then a standard RSA value.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0121), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 300);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        400,
        Some(LengthOutcome::Value(256)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.reason, None);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&rsa_2048)
    );
    assert_eq!(inferred.size.completions, 2);
}

/// Forward-fill onto `Unsupported` pins: AES-KW unwrap parks wrapped
/// material on a view whose sign row already proved `Unsupported`;
/// the row's next touch forward-fills the park through the shared
/// guard, so the row stays `Unsupported` with its first reason.
#[test]
fn keymeta_unsupported_pins_against_forward_fill() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    // Drive ids[0]'s sign row Unsupported first (unmapped subset).
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0121), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    // Park AES-KW unwrap material on ids[0] (ids[1] unwraps).
    let unwrapping = KeymetaCtx::receipt(ids[1], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
    ctx.direct(
        "C_UnwrapKey",
        7,
        Some(0x2109),
        &[unwrapping],
        250,
        Some(LengthOutcome::Value(32)),
        Some(ids[0].as_u64()),
    )
    .expect("unwrap completes");
    // Touch ids[0]'s proved bucket: the start forward-fills the park.
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 300);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 400, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unsupported);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_MAP)
    );
    assert_eq!(inferred.size.detail, None);
    assert_eq!(inferred.size.completions, 2);
}

/// Corroboration mismatch records the named residual without
/// conflicting; the terminal still classifies.
#[test]
fn keymeta_corroboration_mismatch_counts() {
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
        Some(LengthOutcome::Value(257)),
        Some(256),
    );
    assert_eq!(ctx.keyuse.key_use_evidence().corroboration_mismatches, 1);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: None,
            modulus_bytes: 257,
        })
    );
    // Agreement is silent.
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
        Some(LengthOutcome::Value(256)),
        Some(256),
    );
    assert_eq!(ctx.keyuse.key_use_evidence().corroboration_mismatches, 0);
}

/// A receipt-less completion partitions unknown; its length
/// disagreement feeds no mismatch counter (residuals attach to
/// rows, and the gap must never escape a v7 section).
#[test]
fn keymeta_receiptless_mismatched_completion_counts_no_mismatch() {
    let mut ctx = KeymetaCtx::new();
    ctx.start("C_SignInit", 7, Some(0x0001), &[], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(257)),
        Some(256),
    );
    assert_eq!(ctx.keyuse.key_use_evidence().corroboration_mismatches, 0);
}

/// Over-estimate query triple: the dropped query plus the
/// corroborating too-small plus the terminal yield exactly one
/// completion, no conflict.
#[test]
fn keymeta_overestimate_query_yields_one_completion() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    // The query value (72) never reaches the reducer (dropped at the
    // edge); the too-small (64) rides corroboration, the terminal
    // classifies.
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        Some(64),
    );
    assert_eq!(ctx.keyuse.key_use_evidence().corroboration_mismatches, 0);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.completions, 1);
}

/// RSA wrap output sizes the wrapping key; the wrapped key gains no
/// family from the mechanism and no size from this evidence.
#[test]
fn keymeta_rsa_wrap_sizes_wrapping_key() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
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
    let inferred = ctx
        .inference(ids[0].as_u64(), "wrap", "wrapping_key", "unknown")
        .expect("the wrapping row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::Rsa {
                size_class: Some(2048),
                modulus_bytes: 256,
            },
            EvidenceTag::WrapOutput,
        ))
    );
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_OPERATION_KEY_ONLY)
    );
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
}

/// AES-KW wrap output sizes the wrapped key's material (L-8); the
/// wrapping key keeps its family with no size from this evidence.
/// Padded variants are ambiguous; the hybrid wrap sizes neither key.
#[test]
fn keymeta_aes_kw_wrap_sizes_wrapped_material() {
    let mechanism = 0x2109u64;
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(mechanism),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: 24,
                octets: 32,
            },
            EvidenceTag::WrapOutput,
        ))
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "wrap", "wrapping_key", "unknown")
        .expect("the wrapping row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Aes));
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
    // Padded wrap: the wrapped row names the ambiguity.
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x210B),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_PADDING_AMBIGUITY)
    );
    // Hybrid wrap: family `rsa`, size unknown with the hybrid reason.
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x1054),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(296)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[0].as_u64(), "wrap", "wrapping_key", "unknown")
        .expect("the wrapping row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_HYBRID_WRAP_FORMAT)
    );
}

/// RSA unwrap input sizes the unwrapping key with no parking; the
/// fresh view parks nothing (RSA needs no U1).
#[test]
fn keymeta_rsa_unwrap_sizes_unwrapping_key() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let unwrapping = KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
    ctx.direct(
        "C_UnwrapKey",
        7,
        Some(0x0001),
        &[unwrapping],
        100,
        Some(LengthOutcome::Value(256)),
        Some(ids[1].as_u64()),
    )
    .expect("unwrap completes");
    let inferred = ctx
        .inference(ids[0].as_u64(), "unwrap", "unwrapping_key", "unknown")
        .expect("the unwrapping row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::Rsa {
                size_class: Some(2048),
                modulus_bytes: 256,
            },
            EvidenceTag::UnwrapInput,
        ))
    );
    // The fresh view parked nothing: its first use without a length
    // shows no wrapped size (and no metadata rewrite).
    let receipt = KeymetaCtx::receipt(ids[1], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 200);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 300, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "sign", "key", "unknown")
        .expect("the fresh view rows on first use");
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
}

/// U1 forward-fill: AES-KW unwrap parks the unwrapped material on
/// the fresh view; the view's first sealed row carries it without
/// rewriting `metadata_at_use`.
#[test]
fn keymeta_unwrap_u1_forward_fills_first_row() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let unwrapping = KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
    ctx.direct(
        "C_UnwrapKey",
        7,
        Some(0x2109),
        &[unwrapping],
        100,
        Some(LengthOutcome::Value(32)),
        Some(ids[1].as_u64()),
    )
    .expect("unwrap completes");
    assert!(
        ctx.inference(ids[1].as_u64(), "unwrap", "unwrapping_key", "unknown")
            .is_none(),
        "the fresh view has no row before first use"
    );
    let receipt = KeymetaCtx::receipt(ids[1], "C_EncryptInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_EncryptInit", 7, Some(0x1082), &[receipt], 200);
    ctx.end("C_Encrypt", 7, CkRv::OK.0, op_capture(), 300, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row carries the park");
    assert_eq!(inferred.family.value, Some(KeyFamily::Aes));
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: 24,
                octets: 32,
            },
            EvidenceTag::UnwrapInput,
        ))
    );
    // The unwrapping key keeps its family with no size from this
    // evidence (the length was about the fresh view).
    let inferred = ctx
        .inference(ids[0].as_u64(), "unwrap", "unwrapping_key", "unknown")
        .expect("the unwrapping row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Aes));
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
}

/// A refused wrapped-material park is inference-side, never row
/// loss: the refusal counts into the named gap while coverage stays
/// populated (no row was refused).
#[test]
fn keymeta_park_refused_counts_gap_without_partial() {
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(3);
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::with_capacity(1);
    let mut sink = Vec::new();
    let mut ledger = StagingLedger::new();
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(3);
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let receipts = [KeymetaCtx::receipt(
            ids[0],
            "C_UnwrapKey",
            0,
            KeyRole::UnwrappingKey,
            None,
        )];
        let mut c = call("C_UnwrapKey", 7, CkRv::OK.0, 100 + n as u64 * 100);
        c.mechanism = 0x2109;
        c.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NONE;
        let origin = EffectOrigin::from(&c);
        let before = sink.len();
        edge.observe_joint_with_resources(
            &c,
            &origin,
            &receipts,
            &CompletionEvidence {
                length: Some(LengthOutcome::Value(32)),
                fresh_view: Some(view.as_u64()),
            },
            false,
            &mut sink,
        )
        .expect("replay");
        assert_eq!(sink.len(), before + 1, "unwrap {n} emits");
        let effect = sink.last().cloned().expect("effect");
        keyuse.observe_effect_from_stage(instance, &effect, Some(&mut ledger), None, None);
    }
    let evidence = keyuse.key_use_evidence();
    assert_eq!(evidence.parked_refused, 1);
    assert!(
        !evidence.partial,
        "a refused park is inference-side, never row loss"
    );
    let committed = commit(1, &[&staging], &scene.model.project(), &keyuse);
    assert_eq!(committed.status, ObsStatus::Populated);
    assert_eq!(committed.reason, "none");
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the refusal publishes as a named gap");
    assert_eq!(gap.subject, "key_operation");
    assert_eq!(gap.repeats, 1);
}

/// Parked evidence expires with its view on every end path: a
/// retired or access-ended view forward-fills nothing afterwards
/// (destroyed shares the retire arm).
#[test]
fn keymeta_ended_view_park_expires() {
    use crate::semantics_objects::{ObjectEffect, ObjectEffects, ObjectGap};
    for name in ["retired", "access_ended"] {
        let ids = KeymetaCtx::object_ids(2);
        let mut ctx = KeymetaCtx::new();
        let unwrapping =
            KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
        ctx.direct(
            "C_UnwrapKey",
            7,
            Some(0x2109),
            &[unwrapping],
            100,
            Some(LengthOutcome::Value(32)),
            Some(ids[1].as_u64()),
        )
        .expect("unwrap completes");
        let scene = JointScene::new();
        let effect = match name {
            "retired" => ObjectEffect::Retired {
                object: ids[1],
                reason: ObjectGap::SessionClosed,
            },
            _ => ObjectEffect::AccessEnded {
                object: ids[1],
                reason: ObjectGap::SessionClosed,
            },
        };
        ctx.keyuse.apply_invalidations(
            &ObjectEffects {
                effects: vec![effect],
            },
            &scene.model,
        );
        let receipt = KeymetaCtx::receipt(ids[1], "C_EncryptInit", 0, KeyRole::OperationKey, None);
        ctx.start("C_EncryptInit", 7, Some(0x1082), &[receipt], 200);
        ctx.end("C_Encrypt", 7, CkRv::OK.0, op_capture(), 300, None, None);
        let inferred = ctx
            .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
            .unwrap_or_else(|| panic!("{name}: the first row exists"));
        assert_eq!(
            inferred.size.status,
            InferredStatus::Unknown,
            "{name}: no forward fill"
        );
        assert_eq!(inferred.size.detail, None, "{name}: no parked detail");
        assert_eq!(inferred.size.completions, 0, "{name}: no parked completion");
    }
}

/// KEM lengths name parameter sets on the encapsulation rows.
#[test]
fn keymeta_kem_lengths_name_parameter_sets() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_EncapsulateKey",
        0,
        KeyRole::EncapsulationKey,
        None,
    );
    ctx.direct(
        "C_EncapsulateKey",
        7,
        Some(0x0017),
        &[receipt],
        100,
        Some(LengthOutcome::Value(1088)),
        None,
    )
    .expect("encapsulate completes");
    let inferred = ctx
        .inference(
            ids[0].as_u64(),
            "encapsulate",
            "encapsulation_key",
            "unknown",
        )
        .expect("the encapsulate row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::MlKem));
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            EvidenceTag::EncapsulateOutput,
        ))
    );
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_DecapsulateKey",
        0,
        KeyRole::DecapsulationKey,
        None,
    );
    ctx.direct(
        "C_DecapsulateKey",
        7,
        Some(0x0017),
        &[receipt],
        100,
        Some(LengthOutcome::Value(1088)),
        None,
    )
    .expect("decapsulate completes");
    let inferred = ctx
        .inference(
            ids[0].as_u64(),
            "decapsulate",
            "decapsulation_key",
            "unknown",
        )
        .expect("the decapsulate row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::MlKem));
    assert_eq!(
        inferred
            .size
            .detail
            .as_ref()
            .map(|(detail, tag)| (detail.clone(), *tag)),
        Some((
            SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            EvidenceTag::DecapsulateInput,
        ))
    );
}

/// The NSS vendor encapsulate/decapsulate id rows proved end to
/// end: a receipt-bound `C_DecapsulateKey` with mechanism
/// `0xCE53_4381` and a 1088-octet length infers ML-KEM-768 on the
/// proved row (family `ml_kem`, set `ml_kem_768`) and promotes the
/// section to v7 — the vendor-id twin of the standard-ML-KEM
/// proved path.
#[test]
fn nss_vendor_decapsulate_rows_proved_mlkem768() {
    use crate::key_operation_projection::producer::commit;
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_DecapsulateKey",
        0,
        KeyRole::DecapsulationKey,
        None,
    );
    ctx.direct(
        "C_DecapsulateKey",
        7,
        Some(0xCE53_4381),
        &[receipt],
        100,
        Some(LengthOutcome::Value(1088)),
        None,
    )
    .expect("decapsulate completes");
    let inferred = ctx
        .inference(
            ids[0].as_u64(),
            "decapsulate",
            "decapsulation_key",
            "unknown",
        )
        .expect("the decapsulate row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::MlKem));
    assert_eq!(
        inferred
            .size
            .detail
            .as_ref()
            .map(|(detail, tag)| (detail.clone(), *tag)),
        Some((
            SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            EvidenceTag::DecapsulateInput,
        ))
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    assert_eq!(committed.key_operations.len(), 1, "one proved row");
    let row = &committed.key_operations[0];
    assert_eq!(row.category, "decapsulate");
    assert_eq!(row.role, "decapsulation_key");
    let row_inferred = row.inferred.as_ref().expect("the proved row infers");
    assert_eq!(row_inferred.family.value, Some(KeyFamily::MlKem));
    assert_eq!(
        row_inferred
            .size
            .detail
            .as_ref()
            .map(|(detail, tag)| (detail.clone(), *tag)),
        Some((
            SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            EvidenceTag::DecapsulateInput,
        ))
    );
    assert_eq!(
        crate::key_operation_projection::observations_version(&committed),
        7,
        "inferred content promotes its section to v7"
    );
    let section = object_observations_json(&committed);
    assert_eq!(section["version"], 7);
    assert_eq!(
        section["key_operations"][0]["inferred_family"]["value"],
        "ml_kem"
    );
    assert_eq!(
        section["key_operations"][0]["inferred_size"]["detail"]["parameter_set"],
        "ml_kem_768"
    );
}

/// Derive mechanisms type the base key only; the family joins
/// without any length evidence.
#[test]
fn keymeta_derive_types_base_key_only() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_DeriveKey", 0, KeyRole::BaseKey, None);
    ctx.direct("C_DeriveKey", 7, Some(0x1050), &[receipt], 100, None, None)
        .expect("derive completes");
    let inferred = ctx
        .inference(ids[0].as_u64(), "derive", "base_key", "unknown")
        .expect("the base row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
    assert_eq!(ctx.keyuse.inferred_map().len(), 1);
}

/// Verify-recover carries no length position, but its mechanism
/// still infers the family.
#[test]
fn keymeta_verify_recover_infers_family_only() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_VerifyRecoverInit",
        0,
        KeyRole::OperationKey,
        None,
    );
    ctx.start("C_VerifyRecoverInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end(
        "C_VerifyRecover",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        None,
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "verify_recover", "key", "unknown")
        .expect("the verify_recover row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
}

/// Cross-session handle reuse never joins: two views in two sessions
/// row separately, each with its own lengths.
#[test]
fn keymeta_session_reuse_never_joins() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    for (n, key) in ids.iter().enumerate() {
        let session = 7 + n as u64;
        let receipt = KeymetaCtx::receipt(*key, "C_SignInit", 0, KeyRole::OperationKey, None);
        ctx.start("C_SignInit", session, Some(0x0001), &[receipt], 100);
        ctx.end(
            "C_Sign",
            session,
            CkRv::OK.0,
            op_capture(),
            200,
            Some(LengthOutcome::Value(256)),
            None,
        );
    }
    assert_eq!(ctx.keyuse.inferred_map().len(), 2);
    for key in &ids {
        let inferred = ctx
            .inference(key.as_u64(), "sign", "key", "unknown")
            .expect("each view rows alone");
        assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
        assert_eq!(inferred.size.completions, 1);
    }
}

/// A failed Init starts nothing: no row, no family, no size anywhere.
#[test]
fn keymeta_failed_init_attributes_nothing() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    let mut c = init("C_SignInit", 7, 0x0001, 100);
    c.rv = CkRv::GENERAL_ERROR.0;
    let origin = EffectOrigin::from(&c);
    ctx.edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[receipt],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut ctx.sink,
        )
        .expect("joint replay");
    assert!(ctx.sink.is_empty(), "a failed Init emits nothing");
    let c = op("C_Sign", 7, 200);
    let origin = EffectOrigin::from(&c);
    ctx.edge.observe_with_effects(&c, &origin, &mut ctx.sink);
    assert!(ctx.sink.is_empty(), "the orphan op emits nothing");
    assert!(ctx.keyuse.aggregates().is_empty());
    assert!(ctx.keyuse.inferred_map().is_empty());
}
