
// ---------------------------------------------------------------------------
// F16 (7.05 PQC): parameter-set metadata provenance
// ---------------------------------------------------------------------------

/// F16 RED: hostile-width twins for the parameter-set row (P1) and its
/// PQC key-type qualifier (P2). Healthy shapes establish on both
/// layouts; OR-aliased selectors stay excluded, OR-aliased or
/// out-of-range values stay unsupported, and wrong lengths stay
/// malformed. Raw selectors only: no new-variant reference, so this
/// compiles before GREEN and fails on the Establishment assertions.
#[test]
fn pqc_parameter_set_hostile_width() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    // Healthy shapes establish on both layouts: codes 1..=12 for the
    // set, the three PQC key types for the qualifier.
    for (layout, w) in [(l, 8), (i, 4)] {
        for set in 1..=12u64 {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, w, set, layout).status(),
                QueryStatus::Established,
                "set {set} {layout:?}"
            );
        }
        for key_type in [0x49u64, 0x4a, 0x4b] {
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE, w, key_type, layout).status(),
                QueryStatus::Established,
                "key type {key_type:#x} {layout:?}"
            );
        }
        // Exact length: one target word, never a short or wide span.
        for len in [0u64, 1, 2, 7, 10, w + 1, 2 * w] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, len, 2, layout).status(),
                QueryStatus::Malformed,
                "len {len} {layout:?}"
            );
        }
    }
    // Full-width selector equality: ORed high bits are unknown
    // selectors, on both layouts at each layout's word width.
    for (layout, w) in [(l, 8), (i, 4)] {
        for high in [1u64 << 16, 1u64 << 32] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET | high, w, 2, layout).status(),
                QueryStatus::Excluded,
                "selector|{high:#x} {layout:?}"
            );
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE | high, w, 0x4a, layout).status(),
                QueryStatus::Excluded,
                "key-type selector|{high:#x} {layout:?}"
            );
        }
    }
    // Full-width value equality: ORed high bits are unsupported, never
    // narrowed back into the accepted set — including the ia32
    // high-bit reader case (a 4-byte length with a wide value word).
    for (layout, w) in [(l, 8), (i, 4)] {
        for high in [1u64 << 16, 1u64 << 32] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, w, 2 | high, layout).status(),
                QueryStatus::Unsupported,
                "set|{high:#x} {layout:?}"
            );
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE, w, 0x4a | high, layout).status(),
                QueryStatus::Unsupported,
                "key type|{high:#x} {layout:?}"
            );
        }
    }
    // Out-of-range codes refuse on the scalar path, however wide.
    for set in [0u64, 13, 14, 0x100, u32::MAX as u64, u64::MAX] {
        assert_eq!(
            AttrObservation::scalar(CKA_PARAMETER_SET, 8, set, l).status(),
            QueryStatus::Unsupported,
            "set {set:#x}"
        );
    }
    // The parameter set is scalar-only: the curve path never classifies it.
    assert_eq!(
        AttrObservation::curve(CKA_PARAMETER_SET, &[2], l).status(),
        QueryStatus::Malformed,
        "curve path refuses the scalar kind"
    );
}

/// F16 RED: secret-alias twins. The parameter-set selector establishes
/// (the RED member) while the seed, value and id selectors stay
/// excluded at every width, length and value, on both layouts — no
/// read is authorized for them, so nothing classifies however the
/// words look. A hostile caller ORing high bits onto a secret
/// selector, or pointing a parameter-set value word at secrets,
/// changes nothing: exclusion is by selector, classification by
/// finite value membership.
#[test]
fn pqc_parameter_set_secret_alias_twins() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    // The RED member: the approved selector establishes its word.
    assert_eq!(
        AttrObservation::scalar(CKA_PARAMETER_SET, 8, 2, l).status(),
        QueryStatus::Established,
        "the parameter-set word establishes"
    );
    assert_eq!(
        AttrObservation::scalar(CKA_KEY_TYPE, 8, 0x4a, l).status(),
        QueryStatus::Established,
        "the PQC qualifier establishes"
    );
    // Secret selectors stay silent: seed, private value, id.
    for layout in [l, i] {
        for selector in [CKA_SEED, CKA_VALUE, CKA_ID] {
            for (len, value) in [(0, 0), (1, 1), (4, 2), (8, 2), (8, u64::MAX)] {
                assert_eq!(
                    AttrObservation::scalar(selector, len, value, layout).status(),
                    QueryStatus::Excluded,
                    "selector {selector:#x} len {len} {layout:?}"
                );
            }
            for high in [1u64 << 16, 1u64 << 32] {
                assert_eq!(
                    AttrObservation::scalar(selector | high, 8, 2, layout).status(),
                    QueryStatus::Excluded,
                    "secret selector|{high:#x} {layout:?}"
                );
            }
            assert_eq!(
                AttrObservation::size_only(selector).status(),
                QueryStatus::Excluded,
                "size-only selector {selector:#x}"
            );
            assert_eq!(
                AttrObservation::unavailable(selector).status(),
                QueryStatus::Excluded,
                "unavailable selector {selector:#x}"
            );
        }
    }
}

// R2 new-site RED: a symmetric key created in-window with a complete
// finite template (class + key type + value length) establishes those
// facts and labels its view once creation succeeds — no attribute
// query needed. Fails today: requested facts never establish, so the
// established fields stay unknown and the label stays None.
#[test]
fn newsite_created_symmetric_key_establishes_and_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the requested class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the requested key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "creation result establishes the requested size"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Aes { value_len: 32 }),
        "complete creation template labels without a query"
    );
}

// R2 new-site RED: creation promotes finite parameter facts even when
// the template omits the key type (the measured Firefox ephemeral
// keypair shape: curve params, no class/type). The curve establishes,
// but the label stays None: a key type is still required. Fails
// today on the established curve (unknown); the label half pins the
// unchanged completeness rule.
#[test]
fn newsite_created_params_without_type_stay_unlabeled() {
    const X25519_DRAFT: [u8; 11] = [
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01,
    ];
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let public = attrs(&[AttrObservation::curve(
        CKA_EC_PARAMS,
        &X25519_DRAFT,
        LinuxLayout::Lp64,
    )]);
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA).request(0, public),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        matches!(
            v.established.field(SafeAttributeKind::EcParams),
            FieldState::Value(FieldValue::Curve(_))
        ),
        "creation result establishes the requested curve"
    );
    assert_eq!(
        v.label, None,
        "curve without key type: no label (unchanged rule)"
    );
}

// R2 new-site RED: the full HKDF path — a derived HKDF key (class +
// CKK_HKDF + value length) establishes and labels. Fails today:
// the key type and size do not classify and requested facts never
// establish. Asserts through existing API (established fields plus
// label presence); the exact label string is pinned with GREEN.
#[test]
fn newsite_derived_hkdf_key_establishes_and_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x42),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x42),
        "creation result establishes the HKDF key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(48),
        "creation result establishes the requested size"
    );
    assert!(
        v.label.is_some(),
        "complete HKDF creation template labels without a query"
    );
}

// Keymeta §6 generic unlisted-type twin: a creation template carrying
// an unlisted key type (`CKK_CHACHA20`, 0x33) promotes only the
// value-length fact — the key type stays unknown and the view never
// labels. The key is then used under `CKM_CHACHA20`: the use counts
// (`key_uses` 1) without labeling and without establishing any
// mechanism-derived fact; the positive use-side family inference is
// Task 3's §4 engine (a reducer-seam twin beside the source twins in
// `key_operation_tests.rs`, since `ObjectView` carries no family).
#[test]
fn newsite_created_chacha20_key_promotes_value_len_without_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x33),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(CKM_CHACHA20)),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        FieldState::Unknown,
        "the unlisted key type promotes nothing"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the finite value length still promotes"
    );
    assert_eq!(v.key_uses, 1, "the use under CKM_CHACHA20 still counts");
    assert_eq!(v.label, None, "a size alone never labels");
}

// Keymeta §6 gap re-proof (R2-doc §7.3): a `C_DeriveKey` HKDF result
// with full entry evidence (listed entry mechanism, matching
// return mechanism, retained result handle) promotes the derived
// view's finite template and labels it. The entry-evidence
// requirement itself persists by design — without retained entry
// evidence the result stays unavailable (see the guarded twins
// above), which belongs to keyrows/void work, not keymeta.
#[test]
fn newsite_derived_hkdf_via_derive_key_promotes() {
    const HKDF_DERIVE: u64 = 0x402a;
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, call("C_GenerateKey").on(SA), 4, ok().result(0, H1));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x42),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let v = MechanismEvidence::Value;
    let x = h.run(
        5,
        call("C_DeriveKey")
            .on(SA)
            .input(0, H1)
            .mech(v(HKDF_DERIVE))
            .request(0, template),
        6,
        ok().mech(v(HKDF_DERIVE)).result(0, H2),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x42),
        "the derive result establishes the HKDF key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(48),
        "the derive result establishes the requested size"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Hkdf { value_len: 48 }),
        "the derived view labels without a query"
    );
}

// Keymeta §6 generic unlisted-type twin (`CKK_POLY1305`, 0x34),
// through the generate family: same rule — the value length
// promotes, the type stays unknown, the view stays unlabeled.
#[test]
fn newsite_created_poly1305_key_promotes_value_len_without_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x34),
        scalar(CKA_VALUE_LEN, 16),
    ]);
    let x = h.run(
        3,
        call("C_GenerateKey").on(SA).request(0, template),
        4,
        ok().result(0, H1),
    );
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        FieldState::Unknown,
        "the unlisted key type promotes nothing"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(16),
        "the finite value length still promotes"
    );
    assert_eq!(v.label, None, "a size alone never labels");
}

// Keymeta §6 Edwards/Montgomery join (controller KEYMETA-T1 rulings
// 2026-11-16, ruling 1): 0x40 (CKK_EC_EDWARDS) with an established
// ed25519/ed448 curve, and 0x41 (CKK_EC_MONTGOMERY) with an
// established x25519/x448 curve, from the same key's template label
// (both facts are already-captured approved reads; the label is a
// projection). A mismatched curve (Edwards + Montgomery curve, or an
// Edwards/Montgomery type + secp curve), an unestablished curve, or
// an incompatible class (Edwards/Montgomery keys need public_key or
// private_key, like RSA/EC) stays unlabeled while the underlying
// facts keep their established states. The 0x03 + X25519 leg pins
// the unchanged R2 join (any established curve labels under CKK_EC);
// flip it only under a new ruling.
#[test]
fn newsite_created_edwards_montgomery_label_with_matching_curve() {
    const ED25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    const ED448: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x71];
    const X25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x6e];
    const X448: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x6f];
    let edwards_25519 = Some(KeyLabel::Ec {
        curve: SafeCurve::Ed25519,
    });
    let edwards_448 = Some(KeyLabel::Ec {
        curve: SafeCurve::Ed448,
    });
    let montgomery_25519 = Some(KeyLabel::Ec {
        curve: SafeCurve::X25519,
    });
    let montgomery_448 = Some(KeyLabel::Ec {
        curve: SafeCurve::X448,
    });
    for (key_type, class, params, curve, expected, case) in [
        (
            0x40u8,
            3u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            edwards_25519,
            "edwards + ed25519 labels",
        ),
        (
            0x40u8,
            2u64,
            Some(ED448.as_slice()),
            Some(SafeCurve::Ed448),
            edwards_448,
            "edwards + ed448 labels",
        ),
        (
            0x41u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            montgomery_25519,
            "montgomery + x25519 labels",
        ),
        (
            0x41u8,
            2u64,
            Some(X448.as_slice()),
            Some(SafeCurve::X448),
            montgomery_448,
            "montgomery + x448 labels",
        ),
        (
            0x40u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            None,
            "edwards + x25519 (mismatch) stays unlabeled",
        ),
        (
            0x41u8,
            3u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            None,
            "montgomery + ed25519 (mismatch) stays unlabeled",
        ),
        (
            0x40u8,
            3u64,
            Some(SECP256R1.as_slice()),
            Some(SafeCurve::Secp256r1),
            None,
            "edwards + secp256r1 (mismatch) stays unlabeled",
        ),
        (
            0x40u8,
            3u64,
            None,
            None,
            None,
            "edwards without a curve (unestablished) stays unlabeled",
        ),
        (
            0x41u8,
            3u64,
            None,
            None,
            None,
            "montgomery without a curve (unestablished) stays unlabeled",
        ),
        (
            0x40u8,
            4u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            None,
            "edwards + ed25519 on a secret_key class stays unlabeled",
        ),
        (
            0x41u8,
            4u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            None,
            "montgomery + x25519 on a secret_key class stays unlabeled",
        ),
        (
            0x03u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            montgomery_25519,
            "ec + x25519 keeps the R2 label",
        ),
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let mut cells = vec![
            scalar(CKA_CLASS, class),
            scalar(CKA_KEY_TYPE, u64::from(key_type)),
        ];
        if let Some(params) = params {
            cells.push(AttrObservation::curve(
                CKA_EC_PARAMS,
                params,
                LinuxLayout::Lp64,
            ));
        }
        let x = h.run(
            3,
            create(SA).request(0, attrs(&cells)),
            4,
            ok().result(0, H1),
        );
        let e = h.settle(4);
        let id = created(&e, x, 0).unwrap();
        let p = h.project();
        let v = view(&p, id);
        assert_eq!(
            v.established.field(SafeAttributeKind::KeyType),
            scalar_field(u16::from(key_type)),
            "{case}: creation result establishes the requested key type"
        );
        match curve {
            Some(curve) => assert_eq!(
                v.established.field(SafeAttributeKind::EcParams),
                FieldState::Value(FieldValue::Curve(curve)),
                "{case}: creation result establishes the requested curve"
            ),
            None => assert_eq!(
                v.established.field(SafeAttributeKind::EcParams),
                FieldState::Unknown,
                "{case}: no curve fact without a curve attribute"
            ),
        }
        assert_eq!(v.label, expected, "{case}");
    }
}

// Keymeta truncated creation templates (controller KEYMETA-T1
// rulings 2026-11-16, ruling 2): a nine-slot creation template
// promotes from the retained first eight cells only, and the
// truncation itself is recorded on the view. Here the ninth slot
// carries CKA_VALUE_LEN 48 against an in-window 32: the
// first-eight facts establish (the size in slot 3 is a fact), the
// view labels AES-128, the conflicting tail size is unobserved
// (never a conflict), and the view records the truncation so
// unseen fields carry the named reason downstream.
#[test]
fn newsite_created_nine_slot_template_promotes_first_eight_only() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the first-eight class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the first-eight key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the unobserved tail size never conflicts the first-eight size"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ModulusBits),
        scalar_field(2048),
        "creation result establishes the first-eight modulus bits"
    );
    assert!(
        matches!(
            v.established.field(SafeAttributeKind::EcParams),
            FieldState::Value(FieldValue::Curve(SafeCurve::Secp256r1))
        ),
        "creation result establishes the first-eight curve"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ParameterSet),
        scalar_field(1),
        "creation result establishes the first-eight parameter set"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Aes { value_len: 32 }),
        "the first-eight triple labels without a query"
    );
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation on the view"
    );
}

// Keymeta truncated creation templates (controller KEYMETA-T1
// rulings 2026-11-16, ruling 2): a finite attribute past the
// eighth slot is unobserved — the size in slot 9 stays unknown
// (never a default, never an absence claim) while the observed
// class and key type still promote. The view records the
// truncation so the unseen size carries the named reason
// downstream; without the size the view stays unlabeled.
#[test]
fn newsite_created_nine_slot_template_tail_size_stays_unknown() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_ID, 9),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the observed class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the observed key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the tail size stays unknown: nothing inferred past slot 8"
    );
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation on the view"
    );
    assert_eq!(v.label, None, "an AES key without its size never labels");
}

// Fix round 3: per-kind presence in the retained window is recorded
// even for unclassifiable values. A nine-slot template with
// CKA_VALUE_LEN 100 in-window records the kind as seen (so
// projection names the unsupported reason, never the truncation);
// a complete template with the same cell records seen without
// truncation.
#[test]
fn newsite_created_template_records_seen_kinds_despite_values() {
    use crate::semantics_objects::field_index;
    use p11scope_ebpf_common::object_policy::SafeAttributeKind;
    // Truncated: ValueLen 100 in-window, modulus in the tail.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 100),
        scalar(CKA_TOKEN, 1),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_ID, 9),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    assert!(
        v.creation_seen[field_index(SafeAttributeKind::ValueLen)],
        "the in-window unsupported size records as seen"
    );
    assert!(
        !v.creation_seen[field_index(SafeAttributeKind::ModulusBits)],
        "the tail modulus records as never seen"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the unclassifiable size never establishes"
    );
    // Complete: the same unsupported cell without truncation.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 100),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        !v.creation_truncated,
        "the complete template records no truncation"
    );
    assert!(
        v.creation_seen[field_index(SafeAttributeKind::ValueLen)],
        "the unsupported size records as seen on a complete template"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the unclassifiable size never establishes"
    );
}

// Fix round 4 (t3 I1): the curve reason needs a created object whose
// own template was seen. A creation with a captured template records
// `creation_template_seen`; a creation without one (no requested
// list) does not. The slot-1 half of a `C_GenerateKeyPair` records
// `keypair_private`; the slot-0 half does not.
#[test]
fn newsite_created_template_seen_and_pair_half_recorded() {
    // Created with a template: seen, not a private half.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        v.creation_template_seen,
        "a captured template records as seen"
    );
    assert!(!v.keypair_private, "a single creation is no pair half");
    // Created without a template: not seen.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(!v.creation_template_seen, "no requested list, nothing seen");
    assert!(!v.keypair_private, "a single creation is no pair half");
    // A keypair: slot 0 public, slot 1 private, each with its own
    // template seen.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let public = attrs(&[scalar(CKA_CLASS, 2), scalar(CKA_KEY_TYPE, 0x41)]);
    let private = attrs(&[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)]);
    let x = h.run(
        3,
        call("C_GenerateKeyPair")
            .on(SA)
            .request(0, public)
            .request(1, private),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let e = h.settle(4);
    let public_id = created(&e, x, 0).unwrap();
    let private_id = created(&e, x, 1).unwrap();
    let p = h.project();
    let public_view = view(&p, public_id);
    let private_view = view(&p, private_id);
    assert!(
        public_view.creation_template_seen,
        "the public half saw its template"
    );
    assert!(!public_view.keypair_private, "slot 0 is the public half");
    assert!(
        private_view.creation_template_seen,
        "the private half saw its template"
    );
    assert!(private_view.keypair_private, "slot 1 is the private half");
}

// Fix round 4 (t3 M3): a creation template with a read failure
// records `creation_partly_read` and never `creation_template_seen`;
// its observed cells still promote.
#[test]
fn newsite_created_partly_read_template_records_its_failure() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = AttributeList::with_flags(
        &[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)],
        false,
        true,
    );
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(v.creation_partly_read, "the read failure is recorded");
    assert!(!v.creation_template_seen, "a failed template is not seen");
    assert!(!v.creation_truncated, "a read failure is not a truncation");
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x41),
        "the observed type still promotes"
    );
}

// Keymeta §6/K5 source twin: a promoted fact never keeps its source
// past a conflict. The AES size promotes with `creation_success`; a
// later query disagreeing on the size conflicts the field, and the
// contradicted value's provenance clears (fail-closed state, never
// a stale `Some` behind the render mask).
#[test]
fn newsite_promoted_field_conflicting_query_clears_source() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        ok().attrs(attrs(&[scalar(CKA_VALUE_LEN, 16)])),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Conflict(Some(FieldValue::Scalar(32))),
        "the disagreeing query conflicts the promoted size"
    );
    assert_eq!(
        v.established.source(SafeAttributeKind::ValueLen),
        None,
        "a conflicted field carries no source"
    );
}
