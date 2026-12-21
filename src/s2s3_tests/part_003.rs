
struct CloseOutcome {
    p: ObjectProjection,
    x: ObjectId,
    b_old: ObjectId,
    b_new: Option<ObjectId>,
    a_session: SessionIncarnation,
    b_session: SessionIncarnation,
}

fn close_case(
    b_evidence: BEvidence,
    equal: bool,
    b_scope: SlotScope,
    close_rv: CkRv,
) -> CloseOutcome {
    let mut h = Hist::qualified();
    let hb = if equal { H1 } else { H2 };
    let oa = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let ob = h.run(3, open_in(b_scope), 4, ok().session_out(SB));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, get_attrs(SA, H1), 8, ok().attrs(token_attr(0)));
    let b = if b_evidence == BEvidence::CreatedByB {
        h.run(9, create(SB), 10, ok().result(0, hb))
    } else {
        h.run(9, get_size(SB, hb), 10, ok())
    };
    match b_evidence {
        BEvidence::Unknown | BEvidence::CreatedByB => {}
        BEvidence::False => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(0)));
        }
        BEvidence::True => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(1)));
        }
        BEvidence::Conflicted => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(0)));
            h.run(13, get_attrs(SB, hb), 14, ok().attrs(token_attr(1)));
        }
        BEvidence::TrueThenSet => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(1)));
            h.run(
                13,
                call("C_SetAttributeValue").on(SB).input(0, hb),
                14,
                ok(),
            );
        }
    }
    h.run(15, close(SA), 16, rv(close_rv));
    let fresh = h.run(17, get_size(SB, hb), 18, ok());
    let effects = h.settle(18);
    let p = h.project();
    let b_old = if b_evidence == BEvidence::CreatedByB {
        created(&effects, b, 0).unwrap()
    } else {
        sole(first_observed(&effects, b))
    };
    let b_new = first_observed(&effects, fresh).first().copied();
    CloseOutcome {
        x: created(&effects, x, 0).unwrap(),
        b_old,
        b_new,
        a_session: opened(&effects, oa).unwrap(),
        b_session: opened(&effects, ob).unwrap(),
        p,
    }
}

#[test]
fn s2s3_creator_close_scope_unknown_creator_views_retire_uncertain() {
    for evidence in [
        BEvidence::Unknown,
        BEvidence::False,
        BEvidence::Conflicted,
        BEvidence::TrueThenSet,
    ] {
        for equal in [true, false] {
            let o = close_case(evidence, equal, slot(SLOT1), CkRv::OK);
            // B's successful mutation may have reached A's object through an
            // alias, so A's token=false claim is no longer current.
            let x_expected = if evidence == BEvidence::TrueThenSet {
                Lifetime::AccessEnded(ObjectGap::SessionClosed)
            } else {
                Lifetime::Destroyed
            };
            assert_eq!(view(&o.p, o.x).lifetime, x_expected, "{evidence:?}");
            assert_eq!(
                view(&o.p, o.b_old).lifetime,
                Lifetime::Retired(ObjectGap::CloseUncertain),
                "{evidence:?}: B is never declared destroyed"
            );
            let b_new = o.b_new.expect("fresh B observation");
            assert_ne!(b_new, o.b_old);
            assert_eq!(
                view(&o.p, b_new)
                    .established
                    .field(SafeAttributeKind::Token),
                FieldState::Unknown,
                "no metadata carries to the reused handle"
            );
            assert_eq!(
                o.p.session(o.a_session).unwrap().state,
                SessionState::Closed
            );
            assert_eq!(o.p.session(o.b_session).unwrap().state, SessionState::Live);
        }
    }
}

#[test]
fn s2s3_creator_close_scope_exemptions_preserve_b() {
    for evidence in [BEvidence::True, BEvidence::CreatedByB] {
        let o = close_case(evidence, true, slot(SLOT1), CkRv::OK);
        assert_eq!(view(&o.p, o.x).lifetime, Lifetime::Destroyed);
        assert_eq!(view(&o.p, o.b_old).lifetime, Lifetime::Live, "{evidence:?}");
        assert_eq!(o.b_new, None, "B's continuous view is reused, no new ID");
        let expected_refs = if evidence == BEvidence::True { 3 } else { 1 };
        assert_eq!(view(&o.p, o.b_old).references, expected_refs);
    }
    let disjoint = close_case(BEvidence::Unknown, true, slot(SLOT2), CkRv::OK);
    assert_eq!(view(&disjoint.p, disjoint.b_old).lifetime, Lifetime::Live);
    let unknown = close_case(BEvidence::Unknown, true, SlotScope::Unknown, CkRv::OK);
    assert_eq!(
        view(&unknown.p, unknown.b_old).lifetime,
        Lifetime::Retired(ObjectGap::CloseUncertain),
        "unknown slot is compatible, not slot zero"
    );
}

#[test]
fn s2s3_creator_close_scope_failed_and_ambiguous_close() {
    let failed = close_case(BEvidence::Unknown, true, slot(SLOT1), CkRv::FUNCTION_FAILED);
    assert_eq!(view(&failed.p, failed.x).lifetime, Lifetime::Live);
    assert_eq!(view(&failed.p, failed.b_old).lifetime, Lifetime::Live);
    assert_eq!(
        failed.p.session(failed.a_session).unwrap().state,
        SessionState::Live
    );
    for ambiguous in [
        CkRv::GENERAL_ERROR,
        CkRv::SESSION_CLOSED,
        CkRv::DEVICE_REMOVED,
    ] {
        let o = close_case(BEvidence::False, true, slot(SLOT1), ambiguous);
        assert!(
            matches!(view(&o.p, o.x).lifetime, Lifetime::Retired(_)),
            "never synthesize destruction from failure"
        );
        assert!(matches!(view(&o.p, o.b_old).lifetime, Lifetime::Retired(_)));
        assert!(matches!(
            o.p.session(o.a_session).unwrap().state,
            SessionState::Ended(_)
        ));
    }
}

#[test]
fn s2s3_creator_close_scope_own_view_persistence_unknown_ends_observation() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let requested_only = h.run(
        3,
        create(SA).request(0, token_attr(0)),
        4,
        ok().result(0, H1),
    );
    let conflicted = h.run(5, create(SA), 6, ok().result(0, H2));
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(token_attr(0)));
    h.run(9, get_attrs(SA, H2), 10, ok().attrs(token_attr(1)));
    let token = h.run(11, create(SA), 12, ok().result(0, H3));
    h.run(13, get_attrs(SA, H3), 14, ok().attrs(token_attr(1)));
    h.run(15, close(SA), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    for t in [requested_only, conflicted, token] {
        let id = created(&effects, t, 0).unwrap();
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::AccessEnded(ObjectGap::SessionClosed),
            "requested/conflicted/token persistence ends observation only"
        );
    }
}

#[test]
fn s2s3_creator_close_scope_other_domain_unknown_slot_survives() {
    let mut h = Hist::qualified();
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 7, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let b = h.run_in(other, 1, get_size(SB, H1), 2, ok());
    let b_effects = h.settle_in(other, 2);
    h.run(5, close(SA), 6, ok());
    h.settle(6);
    let p = h.project();
    let b_id = sole(first_observed(&b_effects, b));
    assert_eq!(view(&p, b_id).lifetime, Lifetime::Live);
}

#[test]
fn s2s3_creator_close_scope_close_all_logout_and_reopen() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    h.run(9, get_attrs(SA, H1), 10, ok().attrs(token_attr(0)));
    let b = h.run(11, get_size(SB, H2), 12, ok());
    h.run(13, get_attrs(SB, H2), 14, ok().attrs(token_attr(1)));
    let c = h.run(15, get_size(SC, H3), 16, ok());
    h.run(17, call("C_CloseAllSessions").scope(slot(SLOT1)), 18, ok());
    let reopen = h.run(19, open_in(slot(SLOT1)), 20, ok().session_out(SA));
    let found = h.run(21, call("C_FindObjects").on(SA), 22, ok().found(&[H1]));
    let effects = h.settle(22);
    let p = h.project();
    let x_id = created(&effects, x, 0).unwrap();
    let b_id = sole(first_observed(&effects, b));
    let c_id = sole(first_observed(&effects, c));
    assert_eq!(
        view(&p, x_id).lifetime,
        Lifetime::Destroyed,
        "creator closed, token=false"
    );
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::AccessEnded(ObjectGap::SessionClosed),
        "token view access ends without destruction"
    );
    assert_eq!(view(&p, c_id).lifetime, Lifetime::Live, "other slot");
    let new_session = opened(&effects, reopen).unwrap();
    assert_ne!(new_session, view(&p, x_id).session);
    let refound = sole(first_observed(&effects, found));
    assert_ne!(refound, x_id, "equal handles never recover old IDs");

    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    let b = h.run(9, get_size(SB, H2), 10, ok());
    h.run(11, get_attrs(SB, H2), 12, ok().attrs(token_attr(1)));
    let c = h.run(13, get_size(SC, H3), 14, ok());
    h.run(15, call("C_Logout").on(SA), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    for id in [
        created(&effects, x, 0).unwrap(),
        sole(first_observed(&effects, b)),
    ] {
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::Retired(ObjectGap::LogoutUncertain),
            "logout ends accessibility, including token views"
        );
    }
    assert_eq!(
        view(&p, sole(first_observed(&effects, c))).lifetime,
        Lifetime::Live
    );
    assert!(p.sessions.iter().all(|s| s.state == SessionState::Live));
}

#[test]
fn s2s3_creator_close_scope_last_session_close_then_reopen() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let b = h.run(5, get_size(SB, H1), 6, ok());
    h.run(7, get_attrs(SB, H1), 8, ok().attrs(token_attr(1)));
    h.run(9, close(SA), 10, ok());
    h.run(11, close(SB), 12, ok());
    h.run(13, open_in(slot(SLOT1)), 14, ok().session_out(SB));
    let again = h.run(15, get_size(SB, H1), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    let old = sole(first_observed(&effects, b));
    assert_eq!(
        view(&p, old).lifetime,
        Lifetime::AccessEnded(ObjectGap::SessionClosed)
    );
    let new = sole(first_observed(&effects, again));
    assert_ne!(new, old, "token history is not a surviving session binding");
}

#[test]
fn s2s3_creator_close_scope_overlapping_b_result() {
    let run = |b_token: bool| {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
        let seen = h.run(5, get_size(SB, H2), 6, ok());
        if b_token {
            h.run(7, get_attrs(SB, H2), 8, ok().attrs(token_attr(1)));
        }
        let overlap = h.begin(9, get_size(SB, H2));
        h.run(10, close(SA), 11, ok());
        h.done(overlap, 12, ok());
        let effects = h.settle(12);
        let p = h.project();
        let id = sole(first_observed(&effects, seen));
        (unresolved(&effects, overlap), view(&p, id).clone())
    };
    let (gap, v) = run(false);
    assert_eq!(gap, Some(ObjectGap::OverlapUncertain));
    assert_eq!(v.lifetime, Lifetime::Retired(ObjectGap::CloseUncertain));
    assert_eq!(v.references, 1);
    let (gap, v) = run(true);
    assert_eq!(gap, None, "token-view control stays useful");
    assert_eq!(v.lifetime, Lifetime::Live);
    assert_eq!(v.references, 3);
}

// ---------------------------------------------------------------------------
// concurrent_session_contract (C1)
// ---------------------------------------------------------------------------

#[test]
fn s2s3_concurrent_session_contract_separate_sessions_settle() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let before = h.run(5, create(SC), 6, ok().result(0, H9));
    let first = h.settle(6);
    let prior = created(&first, before, 0).unwrap();
    let snapshot = view(&h.project(), prior).clone();
    let a = h.begin(7, create(SA));
    let b = h.run(8, create(SB), 9, ok().result(0, H2));
    h.done(a, 10, ok().result(0, H1));
    let ua = h.run(
        11,
        sign_init(SA, H1),
        12,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let ub = h.run(
        13,
        sign_init(SB, H2),
        14,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(14);
    let p = h.project();
    let ia = created(&effects, a, 0).expect("A creation");
    let ib = created(&effects, b, 0).expect("B creation");
    assert_ne!(ia, ib);
    assert_eq!(view(&p, ia).key_uses, 1);
    assert_eq!(view(&p, ib).key_uses, 1);
    assert!(first_observed(&effects, ua).is_empty() && first_observed(&effects, ub).is_empty());
    assert_eq!(
        view(&p, prior),
        &snapshot,
        "one creation does not advance all objects"
    );
}

#[test]
fn s2s3_concurrent_session_contract_same_session_overlap_is_uncertain() {
    // Controller ruling v080-nss-ec-double R2 (2026-11-21): this pin
    // keeps the conservative contract for CROSS-THREAD (hence
    // unprovable) same-session overlap — the nested call runs on
    // another thread, so re-entry is unprovable and both creations
    // stay fenced under the generic gap, never the precise internal
    // one. The same-thread twin
    // (s2s3_same_thread_nested_binds) proves the
    // same-thread nested re-entry exemption.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let a = h.begin(3, create(SA).thread(THREAD_A));
    let b = h.run(
        4,
        call("C_GenerateKey").on(SA).thread(THREAD_B),
        5,
        ok().result(0, H2),
    );
    h.done(a, 6, ok().result(0, H1));
    let effects = h.settle(6);
    assert_eq!(
        created(&effects, a, 0),
        None,
        "disjoint handles supply no exemption"
    );
    assert_eq!(created(&effects, b, 0), None);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::SameSessionOverlap));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::SameSessionOverlap));
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "cross-thread overlap names no internal gap"
    );
    assert!(h.project().objects.is_empty());
}

#[test]
fn s2s3_same_thread_nested_binds() {
    // Controller ruling v080-nss-ec-double R2 (2026-11-21), positive
    // twin: a call starting and ending on one thread strictly inside
    // another open call on the same session is same-thread nested
    // re-entry (the NSS softoken EC-keygen pairwise self-test
    // shape). The nested pair alone does not obstruct the outer
    // outputs — nothing else is unproven in this scene, so the
    // outer creation's outputs bind and the caller's later uses
    // bind to the created key — while the inner call's key join
    // is withheld under the precise internal gap.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1)
            .thread(THREAD_A)
            .mech(MechanismEvidence::Value(ECDSA)),
        5,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    h.done(outer, 6, ok().result(0, H1).result(1, H2));
    let effects = h.settle(6);
    let public = created(&effects, outer, 0).expect("outer public binds");
    let private = created(&effects, outer, 1).expect("outer private binds");
    assert_ne!(public, private, "pair halves are distinct views");
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameThreadNested),
        "the inner join stays conservative under the precise gap"
    );
    assert_eq!(
        unresolved(&effects, outer),
        None,
        "the outer call binds with no gap at all"
    );
    // The caller's later use binds to the created key: no tombstone
    // was laid on the outer outputs.
    let use_ = h.run(
        7,
        sign_init(SA, H1).mech(MechanismEvidence::Value(ECDSA)),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(8);
    assert_eq!(unresolved(&effects, use_), None, "the later use binds");
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Referenced { call, object, .. }
                if *call == use_ && *object == public
        )),
        "the later use references the created public key"
    );
}

/// The nested pre-scan and the main overlap loop share one collected
/// domain set: a nested pair plus an unrelated cross-thread
/// same-session overlap in one quantum classifies each side exactly.
/// The inner names the precise gap (pre-scan hit); the outer skips
/// its nested inner yet still sees the third call in the main loop
/// (so it stays uncertain instead of binding); the third call stays
/// uncertain. A botched sharing (an emptied or consumed set between
/// the passes) would bind the outer or drop the inner gap.
#[test]
fn s2s3_same_thread_nested_inner_named_while_outer_overlaps() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1)
            .thread(THREAD_A)
            .mech(MechanismEvidence::Value(ECDSA)),
        5,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let third = h.run(
        6,
        call("C_GenerateKey").on(SA).thread(THREAD_B),
        7,
        ok().result(0, H3),
    );
    h.done(outer, 8, ok().result(0, H1).result(1, H2));
    let effects = h.settle(8);
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameThreadNested),
        "the nested inner keeps the precise gap"
    );
    assert_eq!(
        unresolved(&effects, outer),
        Some(ObjectGap::SameSessionOverlap),
        "the outer skips its nested inner but still overlaps the third call"
    );
    assert_eq!(
        unresolved(&effects, third),
        Some(ObjectGap::SameSessionOverlap),
        "the cross-thread overlap stays conservative"
    );
    assert_eq!(created(&effects, outer, 0), None);
    assert_eq!(created(&effects, third, 0), None);
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        1,
        "exactly one nested model gap"
    );
}

#[test]
fn s2s3_same_thread_nested_migrated_return_stays_uncertain() {
    // Controller ruling v080-nss-ec-double R2: the re-entry proof
    // needs the SAME thread at both ends — a nested call returning
    // on another thread is unprovable migration, so both calls keep
    // the conservative gap and nothing binds.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1).thread(THREAD_A),
        5,
        ok().thread(THREAD_B),
    );
    h.done(outer, 6, ok().result(0, H1).result(1, H2));
    let effects = h.settle(6);
    assert_eq!(created(&effects, outer, 0), None);
    assert_eq!(
        unresolved(&effects, outer),
        Some(ObjectGap::SameSessionOverlap)
    );
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameSessionOverlap)
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "a migrated return names no internal gap"
    );
    assert!(h.project().objects.is_empty());
}

/// HY4 R2 F3(b): session separation — same-thread strict nesting on
/// DIFFERENT sessions is not re-entry (the predicate requires equal
/// session handles), so both creations bind with no nested gap.
#[test]
fn s2s3_same_thread_nested_different_sessions_stay_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let outer = h.begin(5, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        6,
        call("C_GenerateKey").on(SB).thread(THREAD_A),
        7,
        ok().result(0, H3),
    );
    h.done(outer, 8, ok().result(0, H1).result(1, H2));
    let effects = h.settle(8);
    assert!(
        created(&effects, outer, 0).is_some(),
        "the outer creation binds"
    );
    assert!(
        created(&effects, inner, 0).is_some(),
        "the cross-session inner binds"
    );
    assert_eq!(unresolved(&effects, outer), None);
    assert_eq!(unresolved(&effects, inner), None);
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "cross-session nesting names no nested gap"
    );
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        0,
        "no nested model gap across sessions"
    );
}

/// HY4 R2 F3(a), sequential tid reuse: the outer call completes
/// before the inner begins on the same numeric thread id (a new
/// thread reusing the tid for a later sequential call). Cut ordering
/// alone refuses nesting (inner.begin exceeds the outer end), so both
/// bind with no nested gap. Overlapping reuse while the outer is
/// still open is fenced before the inner settles (BPF/journal
/// liveness invariant, outside this diff; the `!y.fenced` guards and
/// the P4-M3 fencing tests cover that path).
#[test]
fn s2s3_same_thread_nested_sequential_tid_reuse_stays_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.run(
        3,
        call("C_GenerateKeyPair").on(SA).thread(THREAD_A),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let inner = h.run(
        5,
        call("C_GenerateKey").on(SA).thread(THREAD_A),
        6,
        ok().result(0, H3),
    );
    let effects = h.settle(6);
    assert!(
        created(&effects, outer, 0).is_some(),
        "the outer creation binds"
    );
    assert!(
        created(&effects, inner, 0).is_some(),
        "the later sequential call binds"
    );
    assert_eq!(unresolved(&effects, outer), None);
    assert_eq!(unresolved(&effects, inner), None);
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "sequential tid reuse names no nested gap"
    );
}

/// Same-thread partial (interleaved, non-nested) overlap: two
/// same-session creations on one thread whose intervals intersect
/// without containment (A starts inside nothing, B starts inside A
/// but ends at/after A's end). Strict nesting needs a later begin
/// AND an earlier end, so neither call nests: both keep the
/// conservative gap, nothing binds, and no nested gap is named.
/// This pins the predicate's two temporal arms (`inner.begin <=
/// outer.begin`, `inner_completion.cut >= outer_end`).
#[test]
fn s2s3_same_thread_nested_partial_overlap_stays_uncertain() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let a = h.begin(3, call("C_GenerateKey").on(SA).thread(THREAD_A));
    let b = h.begin(5, call("C_GenerateKey").on(SA).thread(THREAD_A));
    h.done(a, 7, ok().result(0, H1));
    h.done(b, 9, ok().result(0, H2));
    let effects = h.settle(9);
    assert_eq!(created(&effects, a, 0), None);
    assert_eq!(created(&effects, b, 0), None);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::SameSessionOverlap));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::SameSessionOverlap));
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "partial overlap names no nested gap"
    );
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        0,
        "no nested model gap for partial overlap"
    );
    assert!(h.project().objects.is_empty());
}

/// R3 zero-half guard (RVS idea): a zero pid or tid half never nests,
/// even with strict same-thread geometry. Unreachable in production
/// (the journal refuses zero halves at admission), but the model
/// proof stays self-contained. The matrix zeroes one site at a time
/// (inner begin, inner end, outer begin, outer end) in each of the
/// three zero shapes (both halves, low half only, high half only);
/// the all-zero case pins the guard as a whole (RED-first: fails
/// before the guard since 0 == 0 would nest). Each single-zero case
/// also fails thread equality, so the matrix characterizes the guard
/// conjunction rather than proving any one arm necessary alone: a
/// zero-half thread can never equal a live thread, which makes
/// single arms individually redundant given equality (dropping one
/// arm keeps the matrix green; dropping the whole guard fails the
/// all-zero case).
#[test]
fn s2s3_same_thread_nested_zero_thread_halves_stay_uncertain() {
    const BOTH_ZERO: u64 = 0;
    const LOW_HALF_ZERO: u64 = 0x1111_1111_0000_0000;
    const HIGH_HALF_ZERO: u64 = 0x0000_0000_2222_2222;
    let check = |inner_begin: u64, inner_end: u64, outer_begin: u64, outer_end: u64| {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(outer_begin));
        let inner = h.run(
            4,
            sign_init(SA, H1).thread(inner_begin),
            5,
            ok().thread(inner_end),
        );
        h.done(outer, 6, ok().result(0, H1).result(1, H2).thread(outer_end));
        let effects = h.settle(6);
        assert_eq!(created(&effects, outer, 0), None);
        assert_eq!(
            unresolved(&effects, outer),
            Some(ObjectGap::SameSessionOverlap)
        );
        assert_eq!(
            unresolved(&effects, inner),
            Some(ObjectGap::SameSessionOverlap)
        );
        assert!(
            !effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Unresolved {
                    reason: ObjectGap::SameThreadNested,
                    ..
                }
            )),
            "zero thread halves name no nested gap"
        );
        assert!(h.project().objects.is_empty());
    };
    check(BOTH_ZERO, BOTH_ZERO, BOTH_ZERO, BOTH_ZERO);
    for shape in [BOTH_ZERO, LOW_HALF_ZERO, HIGH_HALF_ZERO] {
        check(shape, THREAD_A, THREAD_A, THREAD_A);
        check(THREAD_A, shape, THREAD_A, THREAD_A);
        check(THREAD_A, THREAD_A, shape, THREAD_A);
        check(THREAD_A, THREAD_A, THREAD_A, shape);
    }
}

#[test]
fn s2s3_concurrent_session_contract_cross_session_equal_outputs_collide() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H1));
    h.done(a, 8, ok().result(0, H1));
    let effects = h.settle(8);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::OutputCollision));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::OutputCollision));
    // Strictly ordered equal outputs in separate sessions stay two views.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let b = h.run(7, create(SB), 8, ok().result(0, H1));
    let effects = h.settle(8);
    assert_ne!(
        created(&effects, a, 0).unwrap(),
        created(&effects, b, 0).unwrap()
    );
}

#[test]
fn s2s3_concurrent_session_contract_open_call_holds_then_releases() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H2));
    let held = h.settle(7);
    assert_eq!(
        created(&held, b, 0),
        None,
        "held while the overlapping output is unknown"
    );
    assert!(h.project().objects.is_empty());
    h.done(a, 8, ok().result(0, H1));
    let released = h.settle(8);
    assert!(created(&released, a, 0).is_some());
    assert!(
        created(&released, b, 0).is_some(),
        "distinct outcome proves separation"
    );
}

// ---------------------------------------------------------------------------
// lifecycle_loss_and_prefix_contradiction (H1)
// ---------------------------------------------------------------------------

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_finalize_and_new_era() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, call("C_Finalize"), 6, ok());
    let effects = h.settle(6);
    let p = h.project();
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    assert_eq!(
        h.try_begin_in(0, 7, create(SA)),
        Err(ObjectGap::DomainEnded),
        "finalize ends the initialization era"
    );
    let era = h.add_domain(ObjectDomain::reference(1, 1, 1, 1, 2), true);
    h.run_in(era, 1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run_in(era, 3, get_size(SA, H1), 4, ok());
    let e2 = h.settle_in(era, 4);
    assert_ne!(sole(first_observed(&e2, seen)), id, "no old ID recovery");
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_failed_finalize_keeps_state() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, call("C_Finalize"), 6, rv(CkRv::FUNCTION_FAILED));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Live,
        "no automatic epoch"
    );
    assert!(h.try_begin_in(0, 7, get_size(SA, H1)).is_ok());
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_reference_boundaries() {
    for reason in [
        ObjectGap::Exec,
        ObjectGap::Unload,
        ObjectGap::Fork,
        ObjectGap::Loss,
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let x = h.run(3, create(SA), 4, ok().result(0, H1));
        let effects = h.settle(4);
        let id = created(&effects, x, 0).unwrap();
        h.model
            .invalidate(AffectedScope::Domain(base_domain()), reason, &mut h.ledger);
        let p = h.project();
        assert_eq!(view(&p, id).lifetime, Lifetime::Retired(reason));
        assert_eq!(
            view(&p, id).origin,
            ViewOrigin::Created(CreationFamily::Create)
        );
        assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    }
    // A forked child is a separate domain and inherits nothing.
    let mut h = Hist::qualified();
    let child = h.add_domain(ObjectDomain::reference(2, 1, 1, 1, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let parent = h.run(3, create(SA), 4, ok().result(0, H1));
    let pe = h.settle(4);
    let seen = h.run_in(child, 1, get_size(SA, H1), 2, ok());
    let ce = h.settle_in(child, 2);
    let p = h.project();
    let child_view = view(&p, sole(first_observed(&ce, seen)));
    assert_ne!(child_view.id, created(&pe, parent, 0).unwrap());
    assert_eq!(child_view.creator, None);
    assert_eq!(child_view.origin, ViewOrigin::FirstObserved);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_ended_domain_releases_tickets() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.settle(2);
    let in_flight = h.begin(3, create(SA));
    assert_eq!(h.project().usage.pending_calls, 1);
    h.model.invalidate(
        AffectedScope::Domain(base_domain()),
        ObjectGap::Unload,
        &mut h.ledger,
    );
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "no fence outlives an ended domain"
    );
    let late = h.done(in_flight, 4, ok().result(0, H1));
    assert!(late.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert!(h.project().objects.is_empty());
}
