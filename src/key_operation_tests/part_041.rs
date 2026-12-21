
/// The EC size class renders in JSON: a 64-byte ECDSA signature
/// infers `ec_class` (never a curve name), and the class value
/// validates in the v7 schema's `inferred_size` slot.
#[test]
fn keymeta_ec_size_class_renders_in_json() {
    use crate::key_operation_projection::inferred_size_json;
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x1041), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    let rendered = inferred_size_json(&inferred.size);
    assert_eq!(rendered["detail"]["kind"], "ec_class");
    assert!(rendered["detail"].get("curve").is_none());
    assert_eq!(rendered["detail"]["octets"], 64);
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v7.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut slot_schema = serde_json::json!({"$ref": "#/$defs/inferred_size"});
    slot_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&slot_schema)
        .expect("v7 inferred-size schema builds");
    assert!(
        validator.is_valid(&rendered),
        "the size-class detail validates"
    );
    let schema_file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations-v9.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut slot_schema = serde_json::json!({"$ref": "#/$defs/inferred_size"});
    slot_schema["$defs"] = schema_file["$defs"].clone();
    let validator = jsonschema::options()
        .build(&slot_schema)
        .expect("v9 inferred-size schema builds");
    assert!(
        validator.is_valid(&rendered),
        "the size-class detail validates against v9 too"
    );
}

/// Forward-filled wrapped material never conflicts with typed size
/// evidence: wrapped material measures the encoded key, never the
/// modulus or field, so an AES-KW unwrap followed by an RSA sign
/// leaves the row inferred with the RSA detail — and a typed row
/// touched after a park keeps its typed detail, still inferred.
#[test]
fn keymeta_forward_filled_wrapped_yields_to_typed_detail() {
    let rsa_2048 = SizeDetail::Rsa {
        size_class: Some(2048),
        modulus_bytes: 256,
    };
    // Unwrap parks first; the RSA sign then types the row.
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
    let receipt = KeymetaCtx::receipt(ids[1], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 200);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        300,
        Some(LengthOutcome::Value(256)),
        None,
    );
    let inferred = ctx
        .inference(ids[1].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&rsa_2048)
    );
    // Typed first; the later park touches a typed row.
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[1], "C_SignInit", 0, KeyRole::OperationKey, None);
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
    let unwrapping = KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
    ctx.direct(
        "C_UnwrapKey",
        7,
        Some(0x2109),
        &[unwrapping],
        250,
        Some(LengthOutcome::Value(32)),
        Some(ids[1].as_u64()),
    )
    .expect("unwrap completes");
    let receipt = KeymetaCtx::receipt(ids[1], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 300);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 400, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&rsa_2048)
    );
}

/// A NULL-buffer OK on an output-bearing direct is a length query,
/// like a retained multipart query: observed (calls, mechanism
/// claim) but no operation counted and no terminal emitted, so one
/// real wrap after its query completes exactly once.
#[test]
fn key_operation_direct_query_counts_no_operation() {
    for name in ["C_WrapKey", "C_EncapsulateKey", "C_WrapKeyAuthenticated"] {
        let mut edge = EdgeSemantics::default();
        let mut sink = Vec::new();
        let mut query = call(name, 7, CkRv::OK.0, 100);
        query.mechanism = 0x0001;
        query.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NULL;
        let origin = EffectOrigin::from(&query);
        edge.observe_joint_with_resources(
            &query,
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
        assert!(sink.is_empty(), "{name}: a length query emits no terminal");
        assert_eq!(
            (edge.started(), edge.completed()),
            (0, 0),
            "{name}: a length query counts no operation"
        );
        assert_eq!(
            edge.calls(),
            1,
            "{name}: the query is still an observed call"
        );
        let mut real = call(name, 7, CkRv::OK.0, 200);
        real.mechanism = 0x0001;
        real.capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
        let origin = EffectOrigin::from(&real);
        edge.observe_joint_with_resources(
            &real,
            &origin,
            &[],
            &CompletionEvidence::NONE,
            false,
            &mut sink,
        )
        .expect("replay");
        assert_eq!(sink.len(), 1, "{name}: the real call completes once");
        assert_eq!(
            (edge.started(), edge.completed()),
            (1, 1),
            "{name}: query plus real call counts one operation"
        );
    }
}

/// `unsupported` never blocks a later classified detail: a wrap row
/// whose first AES-KW output is above the admission bound reports
/// unsupported, then a valid wrap output replaces the detail-less
/// unsupported with its classified size.
#[test]
fn keymeta_unsupported_yields_to_later_classified_detail() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(8200)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unsupported);
    assert_eq!(inferred.size.detail, None);
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        200,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::WrappedMaterial {
            material_octets: 24,
            octets: 32,
        })
    );
}

/// Established/inferred compatibility at the reducer seam: an
/// incompatible pair flips the inferred side while the established
/// label stands; compatible pairs show both sides quietly.
#[test]
fn keymeta_established_compat() {
    // RSA-established + ECDSA-inferred: conflicting, established kept.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_SignInit",
        0,
        KeyRole::OperationKey,
        Some(KeyLabel::Rsa { modulus_bits: 2048 }),
    );
    ctx.start("C_SignInit", 7, Some(0x1044), &[receipt], 100);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "rsa_2048")
        .expect("the established row infers");
    assert_eq!(inferred.family.status, InferredStatus::Conflicting);
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    assert_eq!(inferred.family.conflict_value, None);
    // X25519 + ECDH1 derive: compatible, stands inferred.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_DeriveKey",
        0,
        KeyRole::BaseKey,
        Some(KeyLabel::Ec {
            curve: SafeCurve::X25519,
        }),
    );
    ctx.direct("C_DeriveKey", 7, Some(0x1050), &[receipt], 100, None, None)
        .expect("derive completes");
    let inferred = ctx
        .inference(ids[0].as_u64(), "derive", "base_key", "x25519")
        .expect("the derive row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Ec));
    // Generic-secret + HKDF derive: compatible (TLS 1.3 case).
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(
        ids[0],
        "C_DeriveKey",
        0,
        KeyRole::BaseKey,
        Some(KeyLabel::GenericSecret { value_len: 32 }),
    );
    ctx.direct("C_DeriveKey", 7, Some(0x402A), &[receipt], 100, None, None)
        .expect("derive completes");
    let inferred = ctx
        .inference(ids[0].as_u64(), "derive", "base_key", "generic_256")
        .expect("the derive row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Hkdf));
    // XEdDSA + Montgomery: compatible; + Edwards: conflicting.
    for (curve, label, status) in [
        (SafeCurve::X25519, "x25519", InferredStatus::Inferred),
        (SafeCurve::Ed25519, "ed25519", InferredStatus::Conflicting),
    ] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        let receipt = KeymetaCtx::receipt(
            ids[0],
            "C_SignInit",
            0,
            KeyRole::OperationKey,
            Some(KeyLabel::Ec { curve }),
        );
        ctx.start("C_SignInit", 7, Some(0x4029), &[receipt], 100);
        ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", label)
            .expect("the sign row infers");
        assert_eq!(inferred.family.status, status, "{label}");
        assert_eq!(inferred.family.value, Some(KeyFamily::Xeddsa));
    }
}

/// Unlisted mechanisms infer nothing with the named reason; a call
/// without any mechanism names its family unknown with the ruled
/// no_mechanism reason (a zero-completion reason, like the size
/// side's absent-evidence reasons — owner "data always: name what
/// is unknown"), never a bare none.
#[test]
fn keymeta_unlisted_and_missing_mechanism() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0500), &[receipt], 100);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.value, None);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_UNLISTED_MECHANISM)
    );
    assert_eq!(inferred.family.completions, 1);
    // No mechanism at all: no family evidence, so the row names its
    // unknown with no_mechanism and counts no family completion.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, None, &[receipt], 100);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the mechanism-less row names its unknown");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.value, None);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_NO_MECHANISM)
    );
    assert_eq!(inferred.family.completions, 0);
}

/// Ruled contract, direct-call sites: a mechanism-less wrap names
/// family unknown with no_mechanism on both the wrapping-key row
/// (the operation role) and the wrapped row (which gains nothing
/// from the absent mechanism either), with no family completion
/// counted on either.
#[test]
fn keymeta_direct_without_mechanism_names_no_mechanism() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct("C_WrapKey", 7, None, &[wrapping, wrapped], 100, None, None)
        .expect("wrap completes");
    for (object, role) in [
        (ids[0].as_u64(), "wrapping_key"),
        (ids[1].as_u64(), "wrapped_object"),
    ] {
        let inferred = ctx
            .inference(object, "wrap", role, "unknown")
            .unwrap_or_else(|| panic!("the mechanism-less {role} row names its unknown"));
        assert_eq!(inferred.family.status, InferredStatus::Unknown, "{role}");
        assert_eq!(inferred.family.value, None, "{role}");
        assert_eq!(
            inferred.family.reason,
            Some(crate::keymeta::REASON_NO_MECHANISM),
            "{role}"
        );
        assert_eq!(inferred.family.completions, 0, "{role}");
    }
}

/// A missing mechanism is a weak, zero-evidence reason: the row key
/// carries no mechanism, so an unreadable mechanism shares its row with
/// a later observed one, and the later counted evidence replaces the
/// absent reason in either arrival order. Recognized family evidence
/// still pins and clears.
#[test]
fn keymeta_absent_mechanism_yields_to_counted_evidence() {
    const NSS_TLS_PRF_GENERAL_SHA256: u64 = 0xCE53_4365;
    for absent_first in [true, false] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        let (first, second) = if absent_first {
            (None, Some(NSS_TLS_PRF_GENERAL_SHA256))
        } else {
            (Some(NSS_TLS_PRF_GENERAL_SHA256), None)
        };
        for (n, mechanism) in [first, second].into_iter().enumerate() {
            let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
            let ts = 100 + n as u64 * 100;
            ctx.start("C_SignInit", 7, mechanism, &[receipt], ts);
            ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), ts + 50, None, None);
        }
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(inferred.family.status, InferredStatus::Unknown);
        assert_eq!(inferred.family.value, None);
        assert_eq!(
            inferred.family.reason,
            Some(crate::keymeta::REASON_UNLISTED_MECHANISM),
            "absent_first={absent_first}"
        );
        assert_eq!(
            inferred.family.completions, 1,
            "absent_first={absent_first}"
        );
    }
    // Recognized family evidence still pins and clears the absent
    // reason, in either arrival order.
    for absent_first in [true, false] {
        let ids = KeymetaCtx::object_ids(1);
        let mut ctx = KeymetaCtx::new();
        let (first, second) = if absent_first {
            (None, Some(0x0001u64))
        } else {
            (Some(0x0001u64), None)
        };
        for (n, mechanism) in [first, second].into_iter().enumerate() {
            let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
            let ts = 100 + n as u64 * 100;
            ctx.start("C_SignInit", 7, mechanism, &[receipt], ts);
            ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), ts + 50, None, None);
        }
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(
            inferred.family.status,
            InferredStatus::Inferred,
            "absent_first={absent_first}"
        );
        assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
        assert_eq!(inferred.family.reason, None);
        assert_eq!(inferred.family.completions, 1);
    }
}

/// The wrapped-role arm shares the weak-absent contract: a wrap whose
/// mechanism only types the operation key still counts family evidence
/// on the wrapped row, so it replaces a missing-mechanism reason there
/// in either arrival order, while the operation row pins its family.
#[test]
fn keymeta_wrapped_absent_mechanism_yields_to_operation_key_evidence() {
    for absent_first in [true, false] {
        let ids = KeymetaCtx::object_ids(2);
        let mut ctx = KeymetaCtx::new();
        let (first, second) = if absent_first {
            (None, Some(0x0001u64))
        } else {
            (Some(0x0001u64), None)
        };
        for (n, mechanism) in [first, second].into_iter().enumerate() {
            let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
            let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
            let ts = 100 + n as u64 * 100;
            ctx.direct(
                "C_WrapKey",
                7,
                mechanism,
                &[wrapping, wrapped],
                ts,
                None,
                None,
            )
            .expect("wrap completes");
        }
        let inferred = ctx
            .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
            .expect("the wrapped row infers");
        assert_eq!(inferred.family.status, InferredStatus::Unknown);
        assert_eq!(inferred.family.value, None);
        assert_eq!(
            inferred.family.reason,
            Some(crate::keymeta::REASON_OPERATION_KEY_ONLY),
            "absent_first={absent_first}"
        );
        assert_eq!(
            inferred.family.completions, 1,
            "absent_first={absent_first}"
        );
        // The operation row still pins its recognized family either way.
        let inferred = ctx
            .inference(ids[0].as_u64(), "wrap", "wrapping_key", "unknown")
            .expect("the wrapping row infers");
        assert_eq!(inferred.family.status, InferredStatus::Inferred);
        assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
        assert_eq!(inferred.family.reason, None);
        assert_eq!(inferred.family.completions, 1);
    }
}

/// The Firefox key-info shape at the reducer seam: a sign under
/// `CKM_SHA256_HMAC` on an untyped key infers family `generic_secret`
/// (HMAC keys are generic secrets) with one supporting completion,
/// while its admitted length classifies unknown with the named
/// no-length-map reason (HMAC lengths size nothing); a sign under an
/// NSS vendor mechanism infers no family at all — unknown with the
/// named unlisted-mechanism reason — even at an RSA-sized length, so
/// an inferred family comes only from a mechanism that implies it.
#[test]
fn keymeta_hmac_sign_infers_generic_secret_vendor_sign_stays_unknown() {
    const SHA256_HMAC: u64 = 0x0251;
    const NSS_TLS_PRF_GENERAL_SHA256: u64 = 0xCE53_4365;
    // HMAC arm: generic_secret inferred, size unknown with its reason.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(SHA256_HMAC), &[receipt], 100);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(32)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the HMAC sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::GenericSecret));
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_MAP)
    );
    assert_eq!(inferred.size.completions, 1);
    // Vendor arm: no family from a mechanism that implies none, even
    // at an RSA-sized length.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start(
        "C_SignInit",
        7,
        Some(NSS_TLS_PRF_GENERAL_SHA256),
        &[receipt],
        100,
    );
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
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the vendor sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Unknown);
    assert_eq!(inferred.family.value, None);
    assert_eq!(
        inferred.family.reason,
        Some(crate::keymeta::REASON_UNLISTED_MECHANISM)
    );
    assert_eq!(inferred.family.completions, 1);
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_UNLISTED_MECHANISM)
    );
    assert_eq!(inferred.size.completions, 1);
}

/// The §6 Task 3 positive at the reducer seam: a `0x33`-created key
/// (established block label-free) used under `CKM_CHACHA20` infers
/// family `chacha20` while its established block stays unlabeled.
#[test]
fn keymeta_chacha20_use_infers_family() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x1226), &[receipt], 100);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.status, InferredStatus::Inferred);
    assert_eq!(inferred.family.value, Some(KeyFamily::Chacha20));
}

/// The 2041-bit control: a 256-byte signature classifies RSA 2048
/// with the byte count beside it, while `metadata_at_use` never
/// takes `rsa_2048` (inference never labels the established key).
#[test]
fn keymeta_rsa_2041_control() {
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
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::Rsa {
                size_class: Some(2048),
                modulus_bytes: 256,
            },
            EvidenceTag::SignOutput,
        ))
    );
    assert_eq!(inferred.size.completions, 1);
    assert!(
        ctx.inference(ids[0].as_u64(), "sign", "key", "rsa_2048")
            .is_none(),
        "inference never labels metadata_at_use"
    );
}

/// Non-standard RSA lengths mask the class with the byte count only
/// (no `size_class`); short/long admissions hold the bound.
#[test]
fn keymeta_rsa_nonstandard_masks_class() {
    for (octets, status) in [
        (257u64, InferredStatus::Inferred),
        (192u64, InferredStatus::Inferred),
    ] {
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
            Some(LengthOutcome::Value(octets)),
            None,
        );
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(inferred.size.status, status);
        assert_eq!(
            inferred.size.detail,
            Some((
                SizeDetail::Rsa {
                    size_class: None,
                    modulus_bytes: octets,
                },
                EvidenceTag::SignOutput,
            ))
        );
    }
    for octets in [63u64, 2049u64] {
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
            Some(LengthOutcome::Value(octets)),
            None,
        );
        let inferred = ctx
            .inference(ids[0].as_u64(), "sign", "key", "unknown")
            .expect("the sign row infers");
        assert_eq!(inferred.size.status, InferredStatus::Unsupported);
        assert_eq!(
            inferred.size.reason,
            Some(crate::keymeta::REASON_OUTSIDE_ADMISSION_BOUND)
        );
    }
}

/// Same-size rule at the reducer seam: sign and verify rows each
/// hold one RSA-2048 size with their own first tag, never a conflict.
#[test]
fn keymeta_same_size_across_kinds() {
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
        None,
    );
    let receipt = KeymetaCtx::receipt(ids[0], "C_VerifyInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_VerifyInit", 7, Some(0x0001), &[receipt], 300);
    ctx.end(
        "C_Verify",
        7,
        CkRv::OK.0,
        op_capture(),
        400,
        Some(LengthOutcome::Value(256)),
        None,
    );
    for (category, tag) in [
        ("sign", EvidenceTag::SignOutput),
        ("verify", EvidenceTag::VerifyInput),
    ] {
        let inferred = ctx
            .inference(ids[0].as_u64(), category, "key", "unknown")
            .expect("the row infers");
        assert_eq!(inferred.size.status, InferredStatus::Inferred, "{category}");
        assert_eq!(
            inferred.size.detail,
            Some((
                SizeDetail::Rsa {
                    size_class: Some(2048),
                    modulus_bytes: 256,
                },
                tag,
            )),
            "{category}"
        );
    }
}

/// `unsupported` never overwrites `inferred` and never flips; a row
/// with only unsupported evidence shows unsupported.
#[test]
fn keymeta_unsupported_never_flips() {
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
        None,
    );
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0121), &[receipt], 300);
    ctx.end(
        "C_Sign",
        7,
        CkRv::OK.0,
        op_capture(),
        400,
        Some(LengthOutcome::Value(64)),
        None,
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(
        inferred.size.detail.as_ref().map(|(detail, _)| detail),
        Some(&SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        })
    );
    // Unsupported-only row shows unsupported with its named reason.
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
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unsupported);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_MAP)
    );
}
