
/// Failed and cancelled terminals prove nothing: rows keep counters
/// but gain no inference.
#[test]
fn keymeta_failed_and_cancelled_prove_nothing() {
    // Signature-invalid verify (K2): failed, no inference.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_VerifyInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_VerifyInit", 7, Some(0x1044), &[receipt], 100);
    let end = ctx.end(
        "C_Verify",
        7,
        CkRv::SIGNATURE_INVALID.0,
        op_capture(),
        200,
        Some(LengthOutcome::Value(64)),
        None,
    );
    assert_eq!(ended(&end).2, OperationOutcome::Failed);
    assert!(
        ctx.inference(ids[0].as_u64(), "verify", "key", "unknown")
            .is_none(),
        "a failed verify infers nothing"
    );
    // Cancelled sign: no inference.
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    // A competing Init cancels by replacement (session-close
    // cancellation exercises the same unproved-terminal rule): the
    // replacement emits the cancelled terminal BEFORE the new start.
    let receipt2 = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    let c = init("C_SignInit", 7, 0x0001, 300);
    let origin = EffectOrigin::from(&c);
    let before = ctx.sink.len();
    ctx.edge
        .observe_joint_with_resources(
            &c,
            &origin,
            &[receipt2],
            &crate::keymeta::CompletionEvidence::NONE,
            false,
            &mut ctx.sink,
        )
        .expect("joint replay");
    assert_eq!(ctx.sink.len(), before + 2, "replacement emits end+start");
    for effect in &ctx.sink[before..] {
        ctx.keyuse
            .observe_effect_from_stage(ctx.instance, effect, Some(&mut ctx.ledger), None, None);
    }
    let cancelled = ctx
        .sink
        .iter()
        .find(|effect| {
            matches!(
                effect,
                OperationEffect::Ended {
                    outcome: OperationOutcome::Cancelled,
                    ..
                }
            )
        })
        .expect("replacement cancels");
    assert_eq!(ended(cancelled).2, OperationOutcome::Cancelled);
    // Both replacement effects fed above; the cancelled open
    // attributed nothing.
    assert!(
        ctx.inference(ids[0].as_u64(), "sign", "key", "unknown")
            .is_none_or(|inferred| inferred.family.value.is_none()),
        "a cancelled open attributes no family"
    );
}

/// Flag-off mode: a replayed length trailer drops unclassified with
/// the off reason (never counted), while families join unchanged.
#[test]
fn keymeta_flag_off_drops_lengths() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes(false);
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
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_SIZE_INFERENCE_OFF)
    );
    assert_eq!(inferred.size.completions, 0);
}

/// Sizes-unavailable mode (the sizes-off journal retry): a
/// completed call without lengths reads `key_sizes_unavailable`,
/// never the needs-flag reason, while families join unchanged.
#[test]
fn keymeta_sizes_unavailable_names_its_own_reason() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes_unavailable();
    let receipt = KeymetaCtx::receipt(ids[0], "C_SignInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_SignInit", 7, Some(0x0001), &[receipt], 100);
    ctx.end("C_Sign", 7, CkRv::OK.0, op_capture(), 200, None, None);
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.family.value, Some(KeyFamily::Rsa));
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_KEY_SIZES_UNAVAILABLE)
    );
    assert_eq!(inferred.size.completions, 0);
}

/// Off-mode drops unwrap parks (§9 stale/replayed rule): a valued
/// trailer with the flag off parks nothing, so the fresh view's
/// first row carries no forward-filled size.
#[test]
fn keymeta_flag_off_drops_unwrap_parks() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes(false);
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
    let receipt = KeymetaCtx::receipt(ids[1], "C_EncryptInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_EncryptInit", 7, Some(0x1082), &[receipt], 200);
    ctx.end("C_Encrypt", 7, CkRv::OK.0, op_capture(), 300, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row exists");
    assert_eq!(inferred.family.value, Some(KeyFamily::Aes));
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_SIZE_INFERENCE_OFF)
    );
    assert_eq!(inferred.size.completions, 0);
}

/// Off-mode drops unknown-bucket wrap parks too: the same stale
/// trailer rule covers the wrapped-key park site.
#[test]
fn keymeta_flag_off_drops_wrapped_parks() {
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes(false);
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let mut wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    wrapped.attribution_valid = false;
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        100,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    // The wrapped view's first proved use carries no parked size.
    let receipt = KeymetaCtx::receipt(ids[1], "C_EncryptInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_EncryptInit", 7, Some(0x1082), &[receipt], 200);
    ctx.end("C_Encrypt", 7, CkRv::OK.0, op_capture(), 300, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row exists");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_SIZE_INFERENCE_OFF)
    );
    assert_eq!(inferred.size.completions, 0);
}

/// An unusable-association AES-KW wrap parks only admitted material,
/// end to end: under a tight three-slot budget (one wrapping row plus
/// two first uses) an above-bound wrap output (8200) for view A parks
/// nothing, admitted bound outputs (8199) for B, C and D fill the
/// three park slots, and a fifth admitted output for E refuses with
/// the named gap — proving A consumed no slot and B holds one. Each
/// first proved row then publishes: A carries no size, B carries the
/// exact wrapped-material scalars with its wrap tag. A refused park
/// never blocks a later admitted park for the same view (first park
/// wins applies to admitted parks only).
#[test]
fn keymeta_wrap_park_refuses_above_bound_material() {
    use crate::key_operation_projection::key_row_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::WRAPPED_MATERIAL_MAX;
    let ids = KeymetaCtx::object_ids(6);
    let mut ctx = KeymetaCtx::with_capacity(3);
    let above = WRAPPED_MATERIAL_MAX + 9;
    let bound = WRAPPED_MATERIAL_MAX + 8;
    // A above the bound, then admitted B/C/D/E: only E refuses, the
    // positive capacity control (a slot-eating refusal would refuse D
    // too and count two).
    for (view, length) in [
        (ids[1], above),
        (ids[2], bound),
        (ids[3], bound),
        (ids[4], bound),
        (ids[5], bound),
    ] {
        let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
        let mut wrapped = KeymetaCtx::receipt(view, "C_WrapKey", 1, KeyRole::WrappedKey, None);
        wrapped.attribution_valid = false;
        ctx.direct(
            "C_WrapKey",
            7,
            Some(0x2109),
            &[wrapping, wrapped],
            100,
            Some(LengthOutcome::Value(length)),
            None,
        )
        .expect("wrap completes");
    }
    assert_eq!(
        ctx.keyuse.key_use_evidence().parked_refused,
        1,
        "only the fifth park refuses: A parked nothing, B holds a slot"
    );
    // First proved uses: A carries no parked size, B carries the
    // admitted park with its wrap tag.
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let receipt = KeymetaCtx::receipt(view, "C_EncryptInit", 0, KeyRole::OperationKey, None);
        ctx.start(
            "C_EncryptInit",
            7,
            Some(0x1082),
            &[receipt],
            200 + n as u64 * 200,
        );
        ctx.end(
            "C_Encrypt",
            7,
            CkRv::OK.0,
            op_capture(),
            300 + n as u64 * 200,
            None,
            None,
        );
    }
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row exists");
    assert_eq!(
        inferred.size.detail, None,
        "no parked detail above the bound"
    );
    assert_eq!(inferred.size.completions, 0, "no parked completion");
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
    let inferred = ctx
        .inference(ids[2].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row carries the park");
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: WRAPPED_MATERIAL_MAX,
                octets: WRAPPED_MATERIAL_MAX + 8,
            },
            EvidenceTag::WrapOutput,
        ))
    );
    assert_eq!(inferred.size.completions, 1);
    // The published section carries both first rows at version 7: A
    // with no size, B with the exact wrapped-material scalars and its
    // wrap tag, and the capacity refusal beside them as a named gap.
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let section = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(section["version"], 7);
    let rendered = |object: u64| {
        let row = committed
            .key_operations
            .iter()
            .find(|row| row.object == object && row.category == "encrypt")
            .unwrap_or_else(|| panic!("view {object} publishes its first row"));
        key_row_json(row)
    };
    assert_eq!(
        rendered(ids[1].as_u64())["inferred_size"]["status"],
        "unknown"
    );
    assert!(
        rendered(ids[1].as_u64())["inferred_size"]["detail"].is_null(),
        "A publishes no parked size"
    );
    assert_eq!(
        rendered(ids[2].as_u64())["inferred_size"],
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "wrapped_material",
                       "material_octets": WRAPPED_MATERIAL_MAX,
                       "octets": WRAPPED_MATERIAL_MAX + 8,
                       "evidence": "wrap_output", "about": "wrapped"},
            "completions": 1
        })
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the capacity refusal publishes as a named gap");
    assert_eq!(gap.repeats, 1);
    // A refused park occupies no slot for the same view either: an
    // admitted wrap after the refusal parks and forward-fills.
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    for length in [WRAPPED_MATERIAL_MAX + 9, WRAPPED_MATERIAL_MAX + 8] {
        let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
        let mut wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
        wrapped.attribution_valid = false;
        ctx.direct(
            "C_WrapKey",
            7,
            Some(0x2109),
            &[wrapping, wrapped],
            100,
            Some(LengthOutcome::Value(length)),
            None,
        )
        .expect("wrap completes");
    }
    let receipt = KeymetaCtx::receipt(ids[1], "C_EncryptInit", 0, KeyRole::OperationKey, None);
    ctx.start("C_EncryptInit", 7, Some(0x1082), &[receipt], 200);
    ctx.end("C_Encrypt", 7, CkRv::OK.0, op_capture(), 300, None, None);
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row carries the admitted park");
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: WRAPPED_MATERIAL_MAX,
                octets: WRAPPED_MATERIAL_MAX + 8,
            },
            EvidenceTag::WrapOutput,
        )),
        "the refused park blocked nothing"
    );
}

/// A fresh-view AES-KW unwrap parks only admitted material, end to
/// end: under a tight three-slot budget (one unwrapping row plus two
/// first uses) an above-bound unwrap input (8200) for fresh view A
/// parks nothing, admitted bound inputs (8199) for fresh views B, C
/// and D fill the three park slots, and a fifth admitted input for E
/// refuses with the named gap — proving A consumed no slot and B
/// holds one. Every unwrap allocates its own fresh-view id, as the
/// production seam does. Each first proved row then publishes: A
/// carries no size, B carries the exact wrapped-material scalars with
/// its unwrap tag.
#[test]
fn keymeta_unwrap_park_refuses_above_bound_material() {
    use crate::key_operation_projection::key_row_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::WRAPPED_MATERIAL_MAX;
    let ids = KeymetaCtx::object_ids(6);
    let mut ctx = KeymetaCtx::with_capacity(3);
    let above = WRAPPED_MATERIAL_MAX + 9;
    let bound = WRAPPED_MATERIAL_MAX + 8;
    // A above the bound, then admitted B/C/D/E, each unwrap minting
    // its own fresh view: only E refuses, the positive capacity
    // control (a slot-eating refusal would refuse D too and count
    // two).
    for (n, (view, length)) in [
        (ids[1], above),
        (ids[2], bound),
        (ids[3], bound),
        (ids[4], bound),
        (ids[5], bound),
    ]
    .into_iter()
    .enumerate()
    {
        let unwrapping =
            KeymetaCtx::receipt(ids[0], "C_UnwrapKey", 0, KeyRole::UnwrappingKey, None);
        ctx.direct(
            "C_UnwrapKey",
            7,
            Some(0x2109),
            &[unwrapping],
            100 + n as u64 * 100,
            Some(LengthOutcome::Value(length)),
            Some(view.as_u64()),
        )
        .expect("unwrap completes");
    }
    assert_eq!(
        ctx.keyuse.key_use_evidence().parked_refused,
        1,
        "only the fifth park refuses: A parked nothing, B holds a slot"
    );
    // First proved uses: A carries no parked size, B carries the
    // admitted park with its unwrap tag.
    for (n, view) in [ids[1], ids[2]].into_iter().enumerate() {
        let receipt = KeymetaCtx::receipt(view, "C_EncryptInit", 0, KeyRole::OperationKey, None);
        ctx.start(
            "C_EncryptInit",
            7,
            Some(0x1082),
            &[receipt],
            700 + n as u64 * 200,
        );
        ctx.end(
            "C_Encrypt",
            7,
            CkRv::OK.0,
            op_capture(),
            800 + n as u64 * 200,
            None,
            None,
        );
    }
    let inferred = ctx
        .inference(ids[1].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row exists");
    assert_eq!(
        inferred.size.detail, None,
        "no parked detail above the bound"
    );
    assert_eq!(inferred.size.completions, 0, "no parked completion");
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_NO_LENGTH_EVIDENCE)
    );
    let inferred = ctx
        .inference(ids[2].as_u64(), "encrypt", "key", "unknown")
        .expect("the first row carries the park");
    assert_eq!(
        inferred.size.detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: WRAPPED_MATERIAL_MAX,
                octets: WRAPPED_MATERIAL_MAX + 8,
            },
            EvidenceTag::UnwrapInput,
        ))
    );
    assert_eq!(inferred.size.completions, 1);
    // The published section carries both first rows at version 7: A
    // with no size, B with the exact wrapped-material scalars and its
    // unwrap tag, and the capacity refusal beside them as a named gap.
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let section = crate::key_operation_projection::object_observations_json(&committed);
    assert_eq!(section["version"], 7);
    let rendered = |object: u64| {
        let row = committed
            .key_operations
            .iter()
            .find(|row| row.object == object && row.category == "encrypt")
            .unwrap_or_else(|| panic!("view {object} publishes its first row"));
        key_row_json(row)
    };
    assert_eq!(
        rendered(ids[1].as_u64())["inferred_size"]["status"],
        "unknown"
    );
    assert!(
        rendered(ids[1].as_u64())["inferred_size"]["detail"].is_null(),
        "A publishes no parked size"
    );
    assert_eq!(
        rendered(ids[2].as_u64())["inferred_size"],
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "wrapped_material",
                       "material_octets": WRAPPED_MATERIAL_MAX,
                       "octets": WRAPPED_MATERIAL_MAX + 8,
                       "evidence": "unwrap_input", "about": "wrapped"},
            "completions": 1
        })
    );
    let gap = committed
        .gaps
        .iter()
        .find(|gap| gap.reason == "wrapped_park_refused")
        .expect("the capacity refusal publishes as a named gap");
    assert_eq!(gap.repeats, 1);
}

/// Above-bound wrapped evidence never publishes: a direct
/// above-bound completion as first evidence reads unsupported with no
/// detail and publishes exactly that; a refused park forward-fills
/// nothing onto a two-valued row (no capped-fallback inflation); and
/// a direct above-bound completion after two admitted values counts
/// its completion while the pinned pair and the further count stand.
#[test]
fn keymeta_above_bound_wrapped_evidence_never_publishes() {
    use crate::key_operation_projection::key_row_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::WRAPPED_MATERIAL_MAX;
    // First evidence above the bound: the row reads unsupported with
    // no detail, and publishes exactly that (the refusal counts its
    // completion but forwards no size).
    let initial = KeymetaCtx::object_ids(2);
    let mut first = KeymetaCtx::new();
    let wrapping = KeymetaCtx::receipt(initial[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(initial[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    first
        .direct(
            "C_WrapKey",
            7,
            Some(0x2109),
            &[wrapping, wrapped],
            100,
            Some(LengthOutcome::Value(WRAPPED_MATERIAL_MAX + 9)),
            None,
        )
        .expect("wrap completes");
    let inferred = first
        .inference(initial[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the above-bound row exists");
    assert_eq!(inferred.size.status, InferredStatus::Unsupported);
    assert_eq!(inferred.size.detail, None);
    assert_eq!(inferred.size.completions, 1);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_OUTSIDE_ADMISSION_BOUND)
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &first.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.object == initial[1].as_u64() && row.category == "wrap")
        .expect("the above-bound row publishes");
    assert_eq!(
        key_row_json(row)["inferred_size"],
        serde_json::json!({
            "status": "unsupported",
            "detail": null,
            "completions": 1
        })
    );
    let ids = KeymetaCtx::object_ids(2);
    let mut ctx = KeymetaCtx::new();
    // Two admitted wraps pin the pair on the wrapped row.
    for length in [32u64, 40u64] {
        let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
        let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
        ctx.direct(
            "C_WrapKey",
            7,
            Some(0x2109),
            &[wrapping, wrapped],
            100,
            Some(LengthOutcome::Value(length)),
            None,
        )
        .expect("wrap completes");
    }
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row pins two values");
    assert_eq!(inferred.size.status, InferredStatus::Conflicting);
    assert_eq!(inferred.size.completions, 2);
    assert_eq!(inferred.size.further, 0);
    // A refused park for the same view forward-fills nothing on the
    // next touch: the further count stands.
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let mut wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    wrapped.attribution_valid = false;
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        200,
        Some(LengthOutcome::Value(WRAPPED_MATERIAL_MAX + 9)),
        None,
    )
    .expect("wrap completes");
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        300,
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row stands");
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
    assert_eq!(
        inferred.size.conflict_detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: 32,
                octets: 40,
            },
            EvidenceTag::WrapOutput,
        ))
    );
    assert_eq!(
        inferred.size.further, 0,
        "the refused park inflates nothing"
    );
    assert_eq!(inferred.size.completions, 3);
    // A direct above-bound completion counts while the pinned pair
    // and the further count stand.
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        400,
        Some(LengthOutcome::Value(WRAPPED_MATERIAL_MAX + 9)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row stands");
    assert_eq!(inferred.size.status, InferredStatus::Conflicting);
    assert_eq!(inferred.size.completions, 4);
    assert_eq!(inferred.size.further, 0);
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
    assert_eq!(
        inferred.size.conflict_detail,
        Some((
            SizeDetail::WrappedMaterial {
                material_octets: 32,
                octets: 40,
            },
            EvidenceTag::WrapOutput,
        ))
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.object == ids[1].as_u64() && row.category == "wrap")
        .expect("the conflicting row publishes");
    assert_eq!(
        key_row_json(row)["inferred_size"],
        serde_json::json!({
            "status": "conflicting",
            "detail": {"kind": "wrapped_material",
                       "material_octets": 24,
                       "octets": 32,
                       "evidence": "wrap_output", "about": "wrapped"},
            "conflict_detail": {"kind": "wrapped_material",
                       "material_octets": 32,
                       "octets": 40,
                       "evidence": "wrap_output", "about": "wrapped"},
            "completions": 4
        })
    );
}

/// Above-bound wrapped evidence after one admitted value keeps the
/// inferred size: the refusal counts its completion, contributes no
/// new size, and the row still publishes the first value.
#[test]
fn keymeta_above_bound_after_inferred_wrapped_keeps_inferred() {
    use crate::key_operation_projection::key_row_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::WRAPPED_MATERIAL_MAX;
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
        Some(LengthOutcome::Value(32)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row infers");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.completions, 1);
    assert_eq!(inferred.size.reason, None);
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        200,
        Some(LengthOutcome::Value(WRAPPED_MATERIAL_MAX + 9)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row stands");
    assert_eq!(inferred.size.status, InferredStatus::Inferred);
    assert_eq!(inferred.size.completions, 2);
    assert_eq!(inferred.size.reason, None);
    assert_eq!(inferred.size.conflict_detail, None);
    assert_eq!(inferred.size.further, 0);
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
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.object == ids[1].as_u64() && row.category == "wrap")
        .expect("the wrapped row publishes");
    assert_eq!(
        key_row_json(row)["inferred_size"],
        serde_json::json!({
            "status": "inferred",
            "detail": {"kind": "wrapped_material",
                       "material_octets": 24,
                       "octets": 32,
                       "evidence": "wrap_output", "about": "wrapped"},
            "completions": 2
        })
    );
}

/// Above-bound wrapped evidence after a stronger unknown keeps that
/// unknown: a tiny length pins `unmapped_length`, and the refusal
/// counts its completion without flipping to `unsupported`.
#[test]
fn keymeta_above_bound_after_stronger_unknown_wrapped_keeps_unknown() {
    use crate::key_operation_projection::key_row_json;
    use crate::key_operation_projection::producer::commit;
    use crate::keymeta::WRAPPED_MATERIAL_MAX;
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
        Some(LengthOutcome::Value(7)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row exists");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.completions, 1);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_UNMAPPED_LENGTH)
    );
    let wrapping = KeymetaCtx::receipt(ids[0], "C_WrapKey", 0, KeyRole::WrappingKey, None);
    let wrapped = KeymetaCtx::receipt(ids[1], "C_WrapKey", 1, KeyRole::WrappedKey, None);
    ctx.direct(
        "C_WrapKey",
        7,
        Some(0x2109),
        &[wrapping, wrapped],
        200,
        Some(LengthOutcome::Value(WRAPPED_MATERIAL_MAX + 9)),
        None,
    )
    .expect("wrap completes");
    let inferred = ctx
        .inference(ids[1].as_u64(), "wrap", "wrapped_object", "unknown")
        .expect("the wrapped row stands");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(inferred.size.completions, 2);
    assert_eq!(inferred.size.detail, None);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_UNMAPPED_LENGTH)
    );
    let scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let staging = JointStaging::select_joint(Some(&bootstrap));
    let committed = commit(1, &[&staging], &scene.model.project(), &ctx.keyuse);
    let row = committed
        .key_operations
        .iter()
        .find(|row| row.object == ids[1].as_u64() && row.category == "wrap")
        .expect("the wrapped row publishes");
    assert_eq!(
        key_row_json(row)["inferred_size"],
        serde_json::json!({
            "status": "unknown",
            "detail": null,
            "completions": 2
        })
    );
}

/// Off-mode counts no corroboration mismatches: a stale terminal
/// pair with the flag off is not evidence of anything.
#[test]
fn keymeta_flag_off_mismatch_uncounted() {
    let ids = KeymetaCtx::object_ids(1);
    let mut ctx = KeymetaCtx::new();
    ctx.keyuse.set_key_sizes(false);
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
    assert_eq!(
        ctx.keyuse.key_use_evidence().corroboration_mismatches,
        0,
        "a stale pair counts nothing off-mode"
    );
    let inferred = ctx
        .inference(ids[0].as_u64(), "sign", "key", "unknown")
        .expect("the sign row infers");
    assert_eq!(inferred.size.status, InferredStatus::Unknown);
    assert_eq!(
        inferred.size.reason,
        Some(crate::keymeta::REASON_SIZE_INFERENCE_OFF)
    );
}
