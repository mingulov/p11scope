
#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_token_reset_and_local_loss() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT2)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let a = h.run(7, create(SA), 8, ok().result(0, H1));
    let b = h.run(9, create(SB), 10, ok().result(0, H1));
    let c = h.run(11, create(SC), 12, ok().result(0, H3));
    let effects = h.settle(12);
    let (ia, ib, ic) = (
        created(&effects, a, 0).unwrap(),
        created(&effects, b, 0).unwrap(),
        created(&effects, c, 0).unwrap(),
    );
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SC)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let p = h.project();
    assert_eq!(view(&p, ic).lifetime, Lifetime::Retired(ObjectGap::Loss));
    assert_eq!(
        view(&p, ia).lifetime,
        Lifetime::Retired(ObjectGap::Loss),
        "a session loss is an uncertain close+destroy over its compatible scope"
    );
    assert_eq!(view(&p, ib).lifetime, Lifetime::Live, "proven other slot");
    let a_session = view(&p, ia).session;
    assert_eq!(p.session(a_session).unwrap().state, SessionState::Live);
    // SA stays open and proof continues (no pending tickets were lost).
    let d = h.run(15, create(SA), 16, ok().result(0, H4));
    let e = h.settle(16);
    let id = created(&e, d, 0).expect("proof continues after a ticketless loss");
    h.model.invalidate(
        AffectedScope::Slot(base_domain(), slot(SLOT1)),
        ObjectGap::TokenReset,
        &mut h.ledger,
    );
    let p = h.project();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::TokenReset)
    );
    assert_eq!(view(&p, ib).lifetime, Lifetime::Live, "other slot survives");
    h.model
        .invalidate(AffectedScope::Capture, ObjectGap::Loss, &mut h.ledger);
    let p = h.project();
    assert_eq!(view(&p, ib).lifetime, Lifetime::Retired(ObjectGap::Loss));
    // Global loss voids bootstrap: later success publishes nothing.
    let later = h.run(17, create(SB), 18, ok().result(0, H2));
    let e = h.settle(18);
    assert_eq!(created(&e, later, 0), None);
    assert!(p.gap(ObjectGap::Loss) >= 2);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_ordinary_vs_ambiguous_failure() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_SetAttributeValue").on(SA).input(0, H1),
        6,
        rv(CkRv::FUNCTION_FAILED),
    );
    h.run(7, destroy(SA, H1), 8, rv(CkRv::FUNCTION_FAILED));
    let effects = h.settle(8);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), id).lifetime, Lifetime::Live);
    h.run(9, destroy(SA, H1), 10, rv(CkRv::GENERAL_ERROR));
    h.settle(10);
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_downgrades_published_join() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let open_call = h.begin(5, sign_init(SA, H1));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), id).attribution, Attribution::Valid);
    // The completion contradicts the prefix that declared it open through 6.
    let contradiction = h.done(open_call, 5, ok().mech(MechanismEvidence::Value(ECDSA)));
    assert!(contradiction.effects.contains(&ObjectEffect::Downgraded {
        object: id,
        reason: ObjectGap::PrefixContradiction
    }));
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
    assert_eq!(
        v.origin,
        ViewOrigin::Created(CreationFamily::Create),
        "observation retained"
    );
    assert_eq!(
        v.lifetime,
        Lifetime::Retired(ObjectGap::PrefixContradiction)
    );
    assert_eq!(v.key_uses, 0);
    // Dependents cannot use the downgraded join afterwards.
    let later = h.run(
        7,
        sign_init(SA, H1),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let e = h.settle(8);
    assert!(
        first_observed(&e, later).is_empty(),
        "no proof until a new bootstrap"
    );
    assert_eq!(view(&h.project(), id).key_uses, 0);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_open_set_mismatch() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    let id = created(&effects, x, 0).unwrap();
    let _open = h.begin(5, sign_init(SA, H1));
    // A prefix through 6 that omits the registered open call.
    let bad = CompleteInputPrefix::reference(base_domain(), RefCut::reference(6), &[], None);
    h.model.settle(bad, &mut h.ledger);
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
    // A prefix naming an unregistered call is equally contradictory.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let phantom = CompleteInputPrefix::reference(
        base_domain(),
        RefCut::reference(6),
        &[CallKey::reference(5)],
        None,
    );
    h.model.settle(phantom, &mut h.ledger);
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
}

// ---------------------------------------------------------------------------
// reference_bootstrap_and_unsealed_output
// ---------------------------------------------------------------------------

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_requires_bootstrap() {
    let mut h = Hist::unqualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let e = h.settle(4);
    assert_eq!(
        created(&e, x, 0),
        None,
        "an unknown earlier call could affect it"
    );
    for frontier in [5, 6, 7] {
        h.settle(frontier);
    }
    let y = h.run(8, create(SA), 9, ok().result(0, H2));
    let e = h.settle(9);
    assert_eq!(
        created(&e, y, 0),
        None,
        "empty prefixes/timeouts mint no proof"
    );
    let p = h.project();
    assert!(p.objects.is_empty());
    assert!(p.gap(ObjectGap::BootstrapUnproven) >= 2);

    h.rebootstrap(0, 10);
    h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SB));
    let z = h.run(13, create(SB), 14, ok().result(0, H3));
    let pre = h.run(15, get_size(SB, H4), 16, ok());
    let e = h.settle(16);
    assert!(
        created(&e, z, 0).is_some(),
        "constructed bootstrap permits settlement"
    );
    let preexisting = sole(first_observed(&e, pre));
    assert_eq!(view(&h.project(), preexisting).birth, Birth::Unknown);
}

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_represented_old_call_still_affects() {
    let mut h = Hist::unqualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.settle(4);
    // A call already in progress at the bootstrap boundary is represented.
    let old = h.begin(5, destroy(SB, H1));
    h.rebootstrap(0, 6);
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    h.done(old, 9, ok());
    let e = h.settle(9);
    assert_eq!(
        created(&e, x, 0),
        None,
        "the represented old destroy overlaps"
    );
    assert_eq!(unresolved(&e, x), Some(ObjectGap::OverlapUncertain));
}

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_nothing_before_settlement() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.begin(3, create(SA));
    let done = h.done(x, 4, ok().result(0, H1));
    assert!(!has_created(&done), "completion stages privately");
    let p = h.project();
    assert!(
        p.objects.is_empty(),
        "no unsettled object ID, birth or metadata"
    );
    assert!(p.sessions.is_empty(), "no unsettled session ID");
    assert_eq!(p.usage.pending_calls, 2);
    let e = h.settle(4);
    assert!(created(&e, x, 0).is_some());
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "settled tickets are pruned"
    );
}

// ---------------------------------------------------------------------------
// metadata_provenance
// ---------------------------------------------------------------------------

#[test]
fn s2s3_metadata_provenance_requested_and_established_are_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let req = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 0),
    ]);
    let x = h.run(
        3,
        call("C_GenerateKey").on(SA).request(0, req),
        4,
        ok().result(0, H1),
    );
    let partial = attrs(&[
        scalar(CKA_CLASS, 4),
        AttrObservation::unavailable(CKA_KEY_TYPE),
        AttrObservation::size_only(CKA_VALUE_LEN),
    ]);
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        rv(CkRv::ATTRIBUTE_SENSITIVE).attrs(partial),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.requested.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    // R2 new-site: the complete creation template promotes type and
    // size at success; the later unavailable/size-only query neither
    // erases them nor needs to re-establish them.
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::Token),
        FieldState::Unknown
    );
    assert_eq!(
        v.queries[1],
        QueryStatus::Unavailable,
        "KeyType query recorded"
    );
    assert_eq!(
        v.queries[3],
        QueryStatus::SizeOnly,
        "ValueLen query recorded"
    );
    // R2 new-site: the promoted complete triple already labels; the
    // partial query adds nothing.
    assert_eq!(v.label, Some(KeyLabel::Aes { value_len: 32 }));

    // Retry is a new call; it establishes the remaining fields.
    let retry = attrs(&[scalar(CKA_KEY_TYPE, 0x1f), scalar(CKA_VALUE_LEN, 32)]);
    h.run(7, get_attrs(SA, H1), 8, ok().attrs(retry));
    // Unavailable alone does not erase intact previous evidence.
    h.run(
        9,
        get_attrs(SA, H1),
        10,
        ok().attrs(attrs(&[AttrObservation::unavailable(CKA_CLASS)])),
    );
    h.settle(10);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    assert_eq!(v.queries[0], QueryStatus::Unavailable);
    assert_eq!(v.label, Some(KeyLabel::Aes { value_len: 32 }));

    // Conflict, not last-writer-wins.
    h.run(
        11,
        get_attrs(SA, H1),
        12,
        ok().attrs(attrs(&[scalar(CKA_CLASS, 3)])),
    );
    h.settle(12);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        FieldState::Conflict(Some(FieldValue::Scalar(4))),
        "the earlier value's provenance is retained as history"
    );
    assert_eq!(
        v.label, None,
        "class conflict invalidates the combined label"
    );
}

#[test]
fn s2s3_metadata_provenance_set_attribute_invalidates_current_claims() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let rsa = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(rsa));
    h.run(
        7,
        call("C_SetAttributeValue").on(SA).input(0, H1),
        8,
        rv(CkRv::FUNCTION_FAILED),
    );
    let e = h.settle(8);
    let id = created(&e, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), id).label,
        Some(KeyLabel::Rsa { modulus_bits: 2048 })
    );
    h.run(9, call("C_SetAttributeValue").on(SA).input(0, H1), 10, ok());
    h.settle(10);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ModulusBits),
        FieldState::Invalidated(Some(FieldValue::Scalar(2048))),
        "history retained, current claim invalidated"
    );
    assert_eq!(v.label, None);
    assert_eq!(v.lifetime, Lifetime::Live);
}

#[test]
fn s2s3_metadata_provenance_curve_and_type_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let curve = AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(attrs(&[curve])));
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let other = created(&e, x, 1).unwrap();
    assert_eq!(
        view(&h.project(), id)
            .established
            .field(SafeAttributeKind::EcParams),
        FieldState::Value(FieldValue::Curve(SafeCurve::Secp256r1))
    );
    assert_eq!(
        view(&h.project(), id).label,
        None,
        "curve without key type: no label"
    );
    h.run(
        7,
        get_attrs(SA, H1),
        8,
        ok().attrs(attrs(&[scalar(CKA_KEY_TYPE, 3)])),
    );
    h.settle(8);
    assert_eq!(
        view(&h.project(), id).label,
        Some(KeyLabel::Ec {
            curve: SafeCurve::Secp256r1
        })
    );
    // Mismatched type: an AES key type with a curve yields no label.
    let mismatched = attrs(&[
        scalar(CKA_KEY_TYPE, 0x1f),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
    ]);
    h.run(9, get_attrs(SA, H2), 10, ok().attrs(mismatched));
    h.settle(10);
    assert_eq!(view(&h.project(), other).label, None);
}

/// A private key inherits the size of its pair's public key when both
/// handles come from one successful `C_GenerateKeyPair` return: the
/// private view labels `rsa_2048` although its own modulus query was
/// refused. No new read: the public key's established size is reused.
#[test]
fn s2s3_pair_mate_private_key_inherits_public_size() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let public = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(public));
    // The provider refuses CKA_MODULUS_BITS on the private key: it is
    // not an RSA private-key attribute (CKR_ATTRIBUTE_TYPE_INVALID).
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0),
        AttrObservation::unavailable(CKA_MODULUS_BITS),
    ]);
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(private));
    let e = h.settle(8);
    created(&e, x, 0).expect("the public mate is created");
    let private_id = created(&e, x, 1).expect("the private mate is created");
    assert_eq!(
        view(&h.project(), private_id).label,
        Some(KeyLabel::Rsa { modulus_bits: 2048 })
    );
}

/// F16 residual (review item 6): pair inheritance stays RSA-only. A
/// generate-pair ML-DSA private key without its own parameter set
/// gets no label even though its public mate established ML-DSA-65:
/// the mate's parameter set never crosses the pair boundary.
#[test]
fn s2s3_pqc_pair_mate_private_key_inherits_no_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let public = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0x4a),
        scalar(CKA_PARAMETER_SET, 2),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(public));
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0x4a),
        AttrObservation::unavailable(CKA_PARAMETER_SET),
    ]);
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(private));
    let e = h.settle(8);
    let public_id = created(&e, x, 0).expect("the public mate is created");
    let private_id = created(&e, x, 1).expect("the private mate is created");
    assert_eq!(
        view(&h.project(), public_id).label,
        Some(KeyLabel::Pqc(PqcCode::MlDsa65)),
        "the mate's own read labels it"
    );
    assert_eq!(
        view(&h.project(), private_id).label,
        None,
        "the private mate inherits no PQC label"
    );
}

/// An unpaired private key never inherits a size: without a pair mate
/// from the same successful return, the view stays unlabeled.
#[test]
fn s2s3_unpaired_private_key_stays_unlabeled() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0),
        AttrObservation::unavailable(CKA_MODULUS_BITS),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(private));
    let e = h.settle(6);
    let id = created(&e, x, 0).expect("the created view exists");
    assert_eq!(view(&h.project(), id).label, None);
}

/// A failed `C_GenerateKeyPair` mints no pair: the handles never bind
/// mate views, so a later private-key view on one stays unlabeled.
#[test]
fn s2s3_failed_key_pair_creates_no_inheritable_mate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        rv(CkRv::FUNCTION_FAILED).result(0, H1).result(1, H2),
    );
    let g = h.run(
        5,
        get_attrs(SA, H2),
        6,
        ok().attrs(attrs(&[
            scalar(CKA_CLASS, 3),
            scalar(CKA_KEY_TYPE, 0),
            AttrObservation::unavailable(CKA_MODULUS_BITS),
        ])),
    );
    let e = h.settle(6);
    assert_eq!(created(&e, x, 0), None);
    assert_eq!(created(&e, x, 1), None);
    assert!(!has_created(&e), "a failed creation mints no view");
    let id = sole(first_observed(&e, g));
    assert_eq!(view(&h.project(), id).label, None);
}

#[test]
fn s2s3_metadata_provenance_classifiers_reject_unsupported_values() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 4, l).status(),
        QueryStatus::Established
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 4, 4, i).status(),
        QueryStatus::Established
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 4, 4, l).status(),
        QueryStatus::Malformed
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 0x8000_0000, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 4 | (1 << 32), l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS | (1 << 32), 8, 4, l).status(),
        QueryStatus::Excluded
    );
    assert_eq!(
        AttrObservation::scalar(CKA_ID, 8, 4, l).status(),
        QueryStatus::Excluded
    );
    assert_eq!(
        AttrObservation::scalar(CKA_TOKEN, 1, 2, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_EC_PARAMS, 8, 1, l).status(),
        QueryStatus::Malformed
    );
    let mut altered = SECP256R1;
    altered[9] = 0x08;
    assert_eq!(
        AttrObservation::curve(CKA_EC_PARAMS, &altered, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1[..9], l).status(),
        QueryStatus::Malformed
    );
    // Unsupported results establish nothing on a view.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run(
        3,
        get_attrs(SA, H1),
        4,
        ok().attrs(attrs(&[
            AttrObservation::scalar(CKA_CLASS, 8, 0x8000_0000, l),
            AttrObservation::scalar(CKA_ID, 8, 4, l),
        ])),
    );
    let e = h.settle(4);
    let v = view(&h.project(), sole(first_observed(&e, seen))).clone();
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        FieldState::Unknown
    );
    assert_eq!(v.queries[0], QueryStatus::Unsupported);
}

// ---------------------------------------------------------------------------
// bounded_state_and_redaction
// ---------------------------------------------------------------------------

#[test]
fn s2s3_bounded_state_and_redaction_policy_limits() {
    let l = ObjectLimits::policy();
    assert_eq!(l.live_sessions_per_instance, 1_024);
    assert_eq!(l.views_per_instance, 4_096);
    assert_eq!(l.instances, 4_096);
    assert_eq!(l.session_records, 16_384);
    assert_eq!(l.object_records, 65_536);
    assert_eq!(l.pending_calls, 4_096);
    assert_eq!(MAX_ACCESS_RELATIONS, 32, "v3 relation ceiling preserved");
}

#[test]
fn s2s3_bounded_state_and_redaction_one_session_relation_invariant() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, get_size(SB, H1), 8, ok());
    h.run(9, get_size(SA, H1), 10, ok());
    h.run(11, call("C_FindObjects").on(SB), 12, ok().found(&[H1, H2]));
    h.run(13, destroy(SB, H2), 14, ok());
    h.settle(14);
    let p = h.project();
    assert_eq!(p.objects.len(), 3, "equal handles stay per-session views");
    for v in &p.objects {
        let expected = usize::from(v.lifetime == Lifetime::Live);
        assert_eq!(
            v.accessing_sessions, expected,
            "relations are counted from live bindings: one proven session, none once ended"
        );
        assert!(v.accessing_sessions <= MAX_ACCESS_RELATIONS);
    }
    assert!(p.objects.iter().any(|v| v.accessing_sessions == 0));
}

fn small_limits() -> ObjectLimits {
    ObjectLimits {
        live_sessions_per_instance: 2,
        views_per_instance: 3,
        instances: 2,
        session_records: 3,
        object_records: 4,
        pending_calls: 8,
        ..ObjectLimits::policy()
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_live_sessions_n_and_n_plus_one() {
    let mut h = Hist::with_limits(small_limits());
    let a = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let b = h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let c = h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let x = h.run(7, create(SC), 8, ok().result(0, H1));
    let e = h.settle(8);
    assert!(
        opened(&e, a).is_some() && opened(&e, b).is_some(),
        "N sessions admitted"
    );
    assert_eq!(opened(&e, c), None, "N+1 live session refused");
    assert_eq!(
        created(&e, x, 0),
        None,
        "calls on a refused session cannot join"
    );
    assert!(h.project().gap(ObjectGap::SessionCapacity) >= 1);
    // Closing one releases live occupancy; records stay counted.
    h.run(9, close(SA), 10, ok());
    let d = h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SD));
    let e = h.settle(12);
    assert!(
        opened(&e, d).is_some(),
        "third record fits the record budget"
    );
    let d_id = opened(&e, d).unwrap();
    // Ended, settled, unreferenced records are pruned under record pressure
    // (the caps bound occupancy, not lifetime); IDs are never reused.
    h.run(13, close(SB), 14, ok());
    let f = h.run(15, open_in(slot(SLOT1)), 16, ok().session_out(SA));
    let e = h.settle(16);
    let fresh = opened(&e, f).expect("a pruned ended record releases the budget");
    assert!(fresh > d_id, "session IDs are never reused after pruning");
    assert!(h.project().usage.session_records <= 3);
    assert!(h.project().usage.pruned_sessions >= 1);
    // With every record live, capture-wide N+1 is still refused.
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SB));
    let g = h.run_in(other, 3, open_in(slot(SLOT1)), 4, ok().session_out(SC));
    let e = h.settle_in(other, 4);
    assert_eq!(
        opened(&e, g),
        None,
        "capture-wide session records at N=3 refuse N+1"
    );
    assert_eq!(h.project().usage.session_records, 3);
}

#[test]
fn s2s3_bounded_state_and_redaction_object_views_and_records() {
    let mut h = Hist::with_limits(small_limits());
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let made: Vec<CallToken> = [H1, H2, H3, H4]
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let b = 3 + 2 * i as u64;
            h.run(b, create(SA), b + 1, ok().result(0, *raw))
        })
        .collect();
    let e = h.settle(10);
    let ids: Vec<Option<ObjectId>> = made.iter().map(|t| created(&e, *t, 0)).collect();
    assert!(ids[..3].iter().all(Option::is_some), "N views per instance");
    assert_eq!(ids[3], None, "N+1 view refused, not evicted");
    assert_eq!(h.project().gap(ObjectGap::ObjectCapacity), 1);
    assert_eq!(h.project().objects.len(), 3);

    // A second instance shares the capture-wide record budget (4).
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run_in(other, 3, create(SA), 4, ok().result(0, H5));
    let y = h.run_in(other, 5, create(SA), 6, ok().result(0, H6));
    let e = h.settle_in(other, 6);
    assert!(created(&e, x, 0).is_some());
    assert_eq!(created(&e, y, 0), None, "capture-wide N+1 refused");
    assert_eq!(h.project().usage.object_records, 4);
    // Positive history survived every refusal.
    let p = h.project();
    for id in ids[..3].iter().flatten() {
        assert_eq!(view(&p, *id).lifetime, Lifetime::Live);
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_instances_and_ids() {
    let mut h = Hist::with_limits(small_limits());
    let second = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    let third = h.add_domain(ObjectDomain::reference(1, 1, 1, 3, 1), true);
    assert!(h.try_begin_in(0, 1, get_size(SA, H1)).is_ok());
    assert!(h.try_begin_in(second, 1, get_size(SA, H1)).is_ok());
    assert_eq!(
        h.try_begin_in(third, 1, get_size(SA, H1)),
        Err(ObjectGap::UnknownDomain),
        "an unregistered (refused) domain admits no fact"
    );
    assert!(h.project().gap(ObjectGap::InstanceCapacity) >= 1);
    assert_eq!(h.project().usage.domains, 2);

    let limits = ObjectLimits {
        max_object_id: 2,
        max_call_token: 4,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    let a = h.run(1, create(SA), 2, ok().result(0, H1));
    let b = h.run(3, create(SA), 4, ok().result(0, H2));
    let c = h.run(5, create(SA), 6, ok().result(0, H3));
    let e = h.settle(6);
    assert!(created(&e, a, 0).is_some() && created(&e, b, 0).is_some());
    assert_eq!(
        created(&e, c, 0),
        None,
        "object ID exhaustion refuses, never wraps"
    );
    assert!(h.project().gap(ObjectGap::IdExhausted) >= 1);
    assert!(h.try_begin_in(0, 7, get_size(SA, H1)).is_ok());
    assert_eq!(
        h.try_begin_in(0, 9, get_size(SA, H1)),
        Err(ObjectGap::IdExhausted),
        "call tokens are checked and never recycled"
    );
}

#[test]
fn s2s3_bounded_state_and_redaction_cut_exhaustion() {
    let mut h = Hist::qualified();
    let x = h.run(1, create(SA), 2, ok().result(0, H1));
    let top = CompleteInputPrefix::reference(
        base_domain(),
        RefCut::reference(u64::MAX),
        &[],
        Some(RefCut::reference(0)),
    );
    let effects = h.model.settle(top, &mut h.ledger);
    let id = created(&effects, x, 0).expect("published before exhaustion");
    assert_eq!(
        h.try_begin_in(0, u64::MAX, get_size(SA, H1)),
        Err(ObjectGap::ClosedFrontier),
        "no cut follows the maximum frontier"
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::ClosedFrontier),
        "an unrepresentable call costs coverage"
    );
}

fn scale_origin(
    domain: ObjectDomain,
    cut: u64,
    function: &str,
    session: u64,
    input: Option<u64>,
) -> OriginFact {
    OriginFact {
        domain,
        cut: RefCut::reference(cut),
        key: CallKey::reference(cut),
        entry_ns: cut,
        function: fid(function),
        session: HandleInput::Value(sess(session)),
        inputs: [
            input.map_or(HandleInput::Absent, |raw| HandleInput::Value(obj(raw))),
            HandleInput::Absent,
        ],
        requested: [None, None],
        entry_mechanism: MechanismEvidence::NotCaptured,
        scope: SlotScope::Unknown,
        entry_output: OutputEvidence::NotCaptured,
        // Conservative reference default: the fact's own cut as the
        // thread, so begin/end never match and nesting stays
        // unprovable (today's behavior).
        thread: cut,
    }
}

fn scale_created(cut: u64, raw: u64) -> CompletedFact {
    CompletedFact {
        cut: RefCut::reference(cut),
        end_ns: cut,
        rv: CkRv::OK.0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [ResultSlot::Handle(obj(raw)), ResultSlot::NotCaptured],
        session_out: HandleInput::Absent,
        found: FindResult::NotCaptured,
        attributes: None,
        thread: cut,
    }
}

fn count_created(effects: &ObjectEffects) -> usize {
    effects
        .effects
        .iter()
        .filter(|e| matches!(e, ObjectEffect::Created { .. }))
        .count()
}
