
#[test]
fn s2s3_domain_session_isolation_unknown_scope_is_not_slot_zero() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SB));
    let unknown = h.run(3, get_size(SA, H1), 4, ok());
    let known = h.run(5, get_size(SB, H2), 6, ok());
    h.run(7, destroy(SA, H1), 8, ok());
    let effects = h.settle(8);
    let p = h.project();
    let vu = sole(first_observed(&effects, unknown));
    let vk = sole(first_observed(&effects, known));
    assert_eq!(view(&p, vu).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, vk).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias),
        "an unknown-scope destroy is compatible with slot 1, unlike slot 0"
    );
    let su = view(&p, vu).session;
    let session = p.session(su).expect("first-observed session");
    assert_eq!(session.origin, SessionOrigin::FirstObserved);
    assert!(!session.scope_known);
}

// ---------------------------------------------------------------------------
// null_mechanism_init_cancel_does_not_use_supplied_key
// ---------------------------------------------------------------------------

fn s1_call(
    function: &str,
    session: u64,
    mechanism: u64,
    capture_bits: u32,
    rv: CkRv,
) -> SemanticCall {
    SemanticCall {
        function: function.to_string(),
        rv: rv.0,
        session,
        mechanism,
        capture: capture_bits | capture::OUTPUT_NONE,
        ..SemanticCall::default()
    }
}

#[test]
fn s2s3_null_mechanism_init_cancel_does_not_use_supplied_key() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let key_a = h.run(3, call("C_GenerateKey").on(SA), 4, ok().result(0, H1));
    h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let cancel = h.run(7, sign_init(SA, H2), 8, ok().mech(MechanismEvidence::Null));
    let effects = h.settle(8);
    let p = h.project();
    let a = created(&effects, key_a, 0).expect("key A");
    assert_eq!(view(&p, a).key_uses, 1, "only the real Init uses A");
    assert!(
        first_observed(&effects, cancel).is_empty(),
        "no key-B identity"
    );
    assert_eq!(p.objects.len(), 1, "no key-B view, access or use");
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 1);

    // S1 keeps ordinary call accounting and cancels once.
    let mut edge = EdgeSemantics::default();
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        ECDSA,
        capture::MECHANISM_VALUE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        0,
        capture::MECHANISM_NULL,
        CkRv::OK,
    ));
    assert_eq!(edge.calls(), 2);
    assert_eq!(edge.started(), 1);
    assert_eq!(edge.cancelled(), 1);
    assert!(!edge.has_live_operations());
}

#[test]
fn s2s3_null_mechanism_init_cancel_controls_keep_distinct_behavior() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let value = h.run(
        7,
        sign_init(SA, H1),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let unreadable = h.run(
        9,
        sign_init(SB, H2),
        10,
        ok().mech(MechanismEvidence::Unreadable),
    );
    let no_flag = h.run(
        11,
        call("C_MessageDecryptInit").on(SC).input(0, H3),
        12,
        ok().mech(MechanismEvidence::Null),
    );
    let failed = h.run(
        13,
        sign_init(SA, H4),
        14,
        rv(CkRv::FUNCTION_FAILED).mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(14);
    let p = h.project();
    for token in [value, unreadable, no_flag] {
        let id = sole(first_observed(&effects, token));
        assert_eq!(view(&p, id).key_uses, 1);
        assert_eq!(view(&p, id).birth, Birth::Unknown);
    }
    assert!(
        first_observed(&effects, failed).is_empty(),
        "failed Init is no access"
    );
    assert_eq!(p.objects.len(), 3);
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 0);

    let mut edge = EdgeSemantics::default();
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        ECDSA,
        capture::MECHANISM_VALUE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_SignInit",
        SB,
        0,
        capture::MECHANISM_UNREADABLE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_MessageDecryptInit",
        SC,
        0,
        capture::MECHANISM_NULL,
        CkRv::OK,
    ));
    assert_eq!(edge.started(), 3);
    assert_eq!(edge.cancelled(), 0);
    assert_eq!(edge.evidence().semantic_capture_failures, 1);
}

// ---------------------------------------------------------------------------
// deferred_chain_one_prefix (O1)
// ---------------------------------------------------------------------------

fn o1_open_create_use(intermediate: bool, early_dependent_begin: bool) -> ObjectProjection {
    let mut h = Hist::qualified();
    let open = h.begin(1, open_in(slot(SLOT1)));
    h.done(open, 2, ok().session_out(SA));
    if intermediate {
        h.settle(2);
    }
    let made = h.begin(3, create(SA));
    let used = if early_dependent_begin {
        // The dependent's begin is delivered before the predecessor's
        // completion; its reference cut still follows that completion.
        let used = h.begin(5, sign_init(SA, H1));
        h.done(made, 4, ok().result(0, H1));
        used
    } else {
        h.done(made, 4, ok().result(0, H1));
        if intermediate {
            h.settle(4);
        }
        h.begin(5, sign_init(SA, H1))
    };
    h.done(used, 6, ok().mech(MechanismEvidence::Value(ECDSA)));
    h.settle(6);
    h.project()
}

fn o1_shape(p: &ObjectProjection) {
    assert_eq!(p.sessions.len(), 1);
    assert_eq!(p.sessions[0].origin, SessionOrigin::Opened);
    assert_eq!(p.objects.len(), 1);
    let v = &p.objects[0];
    assert_eq!(v.session, p.sessions[0].id);
    assert_eq!(v.creator, Some(p.sessions[0].id));
    assert_eq!(v.origin, ViewOrigin::Created(CreationFamily::Create));
    assert_eq!(v.key_uses, 1);
}

#[test]
fn s2s3_deferred_chain_one_prefix_open_create_use() {
    let stepwise = o1_open_create_use(true, false);
    let delayed = o1_open_create_use(false, false);
    let early = o1_open_create_use(false, true);
    o1_shape(&stepwise);
    o1_shape(&delayed);
    o1_shape(&early);
    assert_eq!(stepwise.objects, delayed.objects);
    assert_eq!(stepwise.sessions, delayed.sessions);
    assert_eq!(delayed.objects, early.objects);
}

#[test]
fn s2s3_deferred_chain_one_prefix_create_use_without_open() {
    let run = |intermediate: bool| {
        let mut h = Hist::qualified();
        h.run(1, create(SA), 2, ok().result(0, H1));
        if intermediate {
            h.settle(2);
        }
        h.run(
            3,
            sign_init(SA, H1),
            4,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        );
        h.settle(4);
        h.project()
    };
    let stepwise = run(true);
    let delayed = run(false);
    assert_eq!(stepwise.objects, delayed.objects);
    assert_eq!(stepwise.sessions, delayed.sessions);
    assert_eq!(delayed.sessions.len(), 1);
    assert_eq!(delayed.sessions[0].origin, SessionOrigin::FirstObserved);
    assert_eq!(delayed.objects.len(), 1);
    assert_eq!(
        delayed.objects[0].origin,
        ViewOrigin::Created(CreationFamily::Create)
    );
    assert_eq!(delayed.objects[0].key_uses, 1);
}

// ---------------------------------------------------------------------------
// stale_origin_and_dependency_fences (O2/O3)
// ---------------------------------------------------------------------------

fn o2_reuse(reverse_delivery: bool) -> (ObjectProjection, Vec<ObjectEffects>) {
    let mut h = Hist::qualified();
    let plan = [
        (1, open_in(slot(SLOT1)), 2, ok().session_out(SA)),
        (3, create(SA), 4, ok().result(0, H1)),
        (
            5,
            sign_init(SA, H1),
            6,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        ),
        (7, destroy(SA, H1), 8, ok()),
        (9, create(SA), 10, ok().result(0, H1)),
        (
            11,
            sign_init(SA, H1),
            12,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        ),
    ];
    let tokens: Vec<CallToken> = plan
        .iter()
        .map(|(begin, c, _, _)| h.begin(*begin, c.clone()))
        .collect();
    let mut order: Vec<usize> = (0..plan.len()).collect();
    if reverse_delivery {
        order.reverse();
    }
    for index in order {
        let (_, _, end, done) = &plan[index];
        h.done(tokens[index], *end, done.clone());
    }
    let effects = h.settle(12);
    let first = created(&effects, tokens[1], 0).expect("first lifetime");
    let second = created(&effects, tokens[4], 0).expect("replacement lifetime");
    assert_ne!(first, second);
    let p = h.project();
    assert_eq!(view(&p, first).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, first).key_uses,
        1,
        "old use joins only the old lifetime"
    );
    assert_eq!(view(&p, second).lifetime, Lifetime::Live);
    assert_eq!(view(&p, second).key_uses, 1);
    (p, vec![effects])
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_destroy_reuse_both_orders() {
    let (forward, _) = o2_reuse(false);
    let (reverse, _) = o2_reuse(true);
    assert_eq!(forward.objects, reverse.objects);
}

fn o2_overlapping_collision(cross_last: bool) -> ObjectProjection {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let long_b = h.begin(5, create(SB));
    if !cross_last {
        h.done(long_b, 12, ok().result(0, H1));
    }
    h.run(6, create(SA), 7, ok().result(0, H1));
    h.run(8, destroy(SA, H1), 9, ok());
    h.run(10, create(SA), 11, ok().result(0, H1));
    if cross_last {
        h.done(long_b, 12, ok().result(0, H1));
    }
    h.settle(12);
    let repair = h.run(13, get_size(SA, H1), 14, ok());
    let effects = h.settle(14);
    assert_eq!(
        unresolved(&effects, repair),
        Some(ObjectGap::DependencyBroken),
        "a later equal handle is no repair proof"
    );
    h.project()
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unresolved_overlap_never_joins() {
    let a = o2_overlapping_collision(false);
    let b = o2_overlapping_collision(true);
    assert!(
        a.objects.is_empty(),
        "overlapping equal outputs stay unknown"
    );
    assert_eq!(a.objects, b.objects);
    assert!(a.gap(ObjectGap::OutputCollision) >= 2);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_predecessor_loss() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let lost_use = h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let lost = h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    assert!(!has_created(&lost));
    let settled = h.settle(6);
    assert!(!has_created(&settled), "lost tickets never publish");
    assert!(first_observed(&settled, lost_use).is_empty());
    assert!(h.project().objects.is_empty());

    h.rebootstrap(0, 7);
    let fresh = h.run(8, create(SA), 9, ok().result(0, H1));
    let used = h.run(
        10,
        sign_init(SA, H1),
        11,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(11);
    let p = h.project();
    let id = created(&effects, fresh, 0).expect("fresh post-boundary creation");
    assert!(first_observed(&effects, used).is_empty());
    assert_eq!(p.objects.len(), 1);
    assert_eq!(view(&p, id).key_uses, 1);
    assert!(p.gap(ObjectGap::Loss) >= 1);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_capacity_keeps_fences() {
    let limits = ObjectLimits {
        pending_calls: 3,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let waiting = h.begin(5, sign_init(SA, H1));
    assert_eq!(
        h.project().usage.pending_calls,
        3,
        "N pending calls admitted"
    );
    let refused = h.try_begin_in(0, 7, get_size(SA, H2));
    assert_eq!(refused, Err(ObjectGap::PendingCapacity), "N+1 refuses");
    assert_eq!(
        h.project().usage.pending_calls,
        3,
        "fences retained after refusal"
    );
    let late = h.done(waiting, 6, ok().mech(MechanismEvidence::Value(ECDSA)));
    assert!(!has_created(&late));
    let effects = h.settle(6);
    assert!(!has_created(&effects), "an unrepresented call blocks proof");
    let p = h.project();
    assert!(p.objects.is_empty());
    assert_eq!(p.gap(ObjectGap::PendingCapacity), 1);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_duplicates() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let made = h.begin(3, create(SA));
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::DuplicateCall),
        "an active logical call is admitted once"
    );
    h.done(made, 4, ok().result(0, H1));
    let again = h.done(made, 4, ok().result(0, H1));
    assert!(again.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DuplicateCompletion
    }));
    let first = h.settle(4);
    assert!(created(&first, made, 0).is_some());
    let second = h.settle(4);
    assert!(
        !has_created(&second),
        "repeated settlement applies nothing twice"
    );
    assert_eq!(h.project().objects.len(), 1);
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::ClosedFrontier),
        "the closed frontier rejects re-entry after retirement"
    );
    let stale = h.done(made, 5, ok().result(0, H2));
    assert!(stale.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert_eq!(h.project().objects.len(), 1);
}

fn unknown_output_collision(first_outcome: Done) -> (ObjectEffects, CallToken) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H2));
    h.done(a, 8, first_outcome);
    (h.settle(8), b)
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unreadable_success_is_not_no_effect() {
    let (effects, b) = unknown_output_collision(ok().unreadable(0));
    assert_eq!(created(&effects, b, 0), None, "unknown output may collide");
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::OutputCollision));
    let (control, b) = unknown_output_collision(rv(CkRv::FUNCTION_FAILED));
    assert!(
        created(&control, b, 0).is_some(),
        "ordinary failure has no output"
    );
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_pending_is_not_replayed() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let pending = h.run(3, create(SA), 4, rv(CkRv::PENDING).result(0, H1));
    let later = h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(6);
    assert_eq!(created(&effects, pending, 0), None);
    let id = sole(first_observed(&effects, later));
    let p = h.project();
    assert_eq!(
        view(&p, id).origin,
        ViewOrigin::FirstObserved,
        "no async replay"
    );
    assert_eq!(view(&p, id).birth, Birth::Unknown);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_timeout_mints_no_proof() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT2)), 4, ok().session_out(SB));
    let _stuck = h.begin(5, create(SA));
    let other = h.run(6, create(SB), 7, ok().result(0, H2));
    let held = h.settle(7);
    assert_eq!(
        created(&held, other, 0),
        None,
        "a prefix does not settle past an open call"
    );
    assert_eq!(h.project().usage.pending_calls, 2);
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let after = h.settle(8);
    assert!(!has_created(&after), "timeout/loss mints no proof");
    assert!(h.project().objects.is_empty());
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unreadable_inputs_stay_unknown() {
    let mut h = Hist::qualified();
    let open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let unreadable_key = h.run(
        3,
        call("C_SignInit").on(SA).input_unreadable(0),
        4,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let mut unreadable_session = sign_init(SB, H1);
    unreadable_session.session = HandleInput::Unreadable;
    let no_session = h.run(
        5,
        unreadable_session,
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let unreadable_find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::Unreadable;
    h.done(unreadable_find, 8, done);
    let many = [H1, H2, H3, H4, H5, H6, H7, H8, H9];
    let truncated = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&many));
    let closed = h.run(11, close(SA), 12, ok());
    let effects = h.settle(12);
    assert_eq!(
        unresolved(&effects, unreadable_key),
        Some(ObjectGap::UnprovenInput)
    );
    assert_eq!(
        unresolved(&effects, no_session),
        Some(ObjectGap::UnprovenSession)
    );
    assert!(first_observed(&effects, unreadable_find).is_empty());
    assert_eq!(
        first_observed(&effects, truncated).len(),
        8,
        "at most eight find handles"
    );
    let session = opened(&effects, open).unwrap();
    assert!(effects.effects.contains(&ObjectEffect::SessionEnded {
        session,
        end: SessionEnd::Closed
    }));
    let _ = closed;
    let p = h.project();
    assert_eq!(p.objects.len(), 8);
    assert_eq!(
        p.sessions.len(),
        1,
        "an unreadable selector mints no session"
    );
}

/// An unreadable `C_FindObjects` result names its lost output with an
/// `OutputUnreadable` gap — like a truncated result does — instead of
/// dropping the find silently with a complete-looking observation.
#[test]
fn unreadable_find_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let unreadable_find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::Unreadable;
    h.done(unreadable_find, 8, done);
    let effects = h.settle(8);
    assert!(first_observed(&effects, unreadable_find).is_empty());
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "an unreadable find must name its lost output: {:?}",
        effects.effects
    );
}

/// A `C_FindObjects` result that was never captured names nothing: no
/// output was attempted, so no output gap is filed.
#[test]
fn not_captured_find_stays_silent() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::NotCaptured;
    h.done(find, 8, done);
    let effects = h.settle(8);
    assert!(first_observed(&effects, find).is_empty());
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "a never-captured find files no output gap: {:?}",
        effects.effects
    );
}

/// A truncated `C_FindObjects` result keeps its eight handles and names
/// the dropped remainder with an `OutputUnreadable` gap.
#[test]
fn truncated_find_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let many = [H1, H2, H3, H4, H5, H6, H7, H8, H9];
    let truncated = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&many));
    let effects = h.settle(10);
    assert_eq!(first_observed(&effects, truncated).len(), 8);
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "a truncated find must name its dropped remainder: {:?}",
        effects.effects
    );
}

/// A `C_OpenSession` whose returned handle is unreadable opens no
/// session and leaves the call attributed unknown with an
/// `OutputUnreadable` gap instead of a silent no-op.
#[test]
fn unreadable_open_output_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let open = h.begin(1, open_in(slot(SLOT1)));
    let mut done = ok();
    done.session_out = HandleInput::Unreadable;
    h.done(open, 2, done);
    let effects = h.settle(2);
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                call,
                reason: ObjectGap::OutputUnreadable
            } if *call == open
        )),
        "an unreadable open output must stay call-attributed unknown: {:?}",
        effects.effects
    );
}

// ---------------------------------------------------------------------------
// destroy_other_session_scope (D1/D2)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Persist {
    Unknown,
    False,
    True,
}

fn d1_case(equal: bool, b_persist: Persist, a_first_observed: bool, reverse: bool) {
    let mut h = Hist::qualified();
    let hb = if equal { H1 } else { H2 };
    let mut plan: Vec<(u64, Call, u64, Done)> = vec![
        (1, open_in(slot(SLOT1)), 2, ok().session_out(SA)),
        (3, open_in(slot(SLOT1)), 4, ok().session_out(SB)),
    ];
    if a_first_observed {
        plan.push((5, get_size(SA, H1), 6, ok()));
    } else {
        plan.push((5, create(SA), 6, ok().result(0, H1)));
    }
    plan.push((7, get_size(SB, hb), 8, ok()));
    match b_persist {
        Persist::Unknown => {}
        Persist::False => plan.push((9, get_attrs(SB, hb), 10, ok().attrs(token_attr(0)))),
        Persist::True => plan.push((9, get_attrs(SB, hb), 10, ok().attrs(token_attr(1)))),
    }
    plan.push((11, destroy(SA, H1), 12, ok()));
    plan.push((13, get_size(SB, hb), 14, ok()));
    let tokens: Vec<CallToken> = plan
        .iter()
        .map(|(b, c, _, _)| h.begin(*b, c.clone()))
        .collect();
    let mut order: Vec<usize> = (0..plan.len()).collect();
    if reverse {
        order.reverse();
    }
    for i in order {
        h.done(tokens[i], plan[i].2, plan[i].3.clone());
    }
    let effects = h.settle(14);
    let p = h.project();
    let target = if a_first_observed {
        sole(first_observed(&effects, tokens[2]))
    } else {
        created(&effects, tokens[2], 0).expect("A's created target")
    };
    let b_old = sole(first_observed(&effects, tokens[3]));
    let b_new = sole(first_observed(&effects, *tokens.last().unwrap()));
    assert_eq!(view(&p, target).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, b_old).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias),
        "B's possibly shared view retires uncertain, never destroyed"
    );
    assert_ne!(
        b_new, b_old,
        "B's reused handle gets a new first-observed ID"
    );
    let fresh = view(&p, b_new);
    assert_eq!(fresh.origin, ViewOrigin::FirstObserved);
    assert_eq!(fresh.birth, Birth::Unknown);
    assert_eq!(
        fresh.established.field(SafeAttributeKind::Token),
        FieldState::Unknown
    );
    assert_eq!(fresh.references, 1);
}

#[test]
fn s2s3_destroy_other_session_scope_d1_matrix() {
    for equal in [true, false] {
        for persist in [Persist::Unknown, Persist::False, Persist::True] {
            for first in [false, true] {
                for reverse in [false, true] {
                    d1_case(equal, persist, first, reverse);
                }
            }
        }
    }
}

/// A creates H1 in slot1; B's view of H2 comes from `b_view`; A destroys.
fn d2_case(b_scope: SlotScope, b_creates: bool, destroy_rv: CkRv) -> (Lifetime, Lifetime) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(b_scope), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let b = if b_creates {
        h.run(7, create(SB), 8, ok().result(0, H1))
    } else {
        h.run(7, get_size(SB, H2), 8, ok())
    };
    h.run(9, destroy(SA, H1), 10, rv(destroy_rv));
    let effects = h.settle(10);
    let p = h.project();
    let a_id = created(&effects, a, 0).expect("A view");
    let b_id = if b_creates {
        created(&effects, b, 0).expect("B created view")
    } else {
        sole(first_observed(&effects, b))
    };
    (view(&p, a_id).lifetime, view(&p, b_id).lifetime)
}

#[test]
fn s2s3_destroy_other_session_scope_d2_controls() {
    // Proven different slot: disjoint.
    assert_eq!(
        d2_case(slot(SLOT2), false, CkRv::OK),
        (Lifetime::Destroyed, Lifetime::Live)
    );
    // Distinct continuous creations survive even with equal handles.
    assert_eq!(
        d2_case(slot(SLOT1), true, CkRv::OK),
        (Lifetime::Destroyed, Lifetime::Live)
    );
    // Unknown B scope is compatible.
    assert_eq!(
        d2_case(SlotScope::Unknown, false, CkRv::OK),
        (
            Lifetime::Destroyed,
            Lifetime::Retired(ObjectGap::DestroyAlias)
        )
    );
    // Ordinary failed destroy: no transition at all.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::FUNCTION_FAILED),
        (Lifetime::Live, Lifetime::Live)
    );
    // Invalid handle ends A's access only.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::OBJECT_HANDLE_INVALID),
        (
            Lifetime::AccessEnded(ObjectGap::InvalidHandle),
            Lifetime::Live
        )
    );
    // Ambiguous failure: uncertainty, never destruction.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::GENERAL_ERROR),
        (
            Lifetime::Retired(ObjectGap::AmbiguousOutcome),
            Lifetime::Retired(ObjectGap::DestroyAlias)
        )
    );
}

#[test]
fn s2s3_destroy_other_session_scope_first_observed_target_may_be_b_creation() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let b = h.run(5, create(SB), 6, ok().result(0, H2));
    let a = h.run(7, get_size(SA, H1), 8, ok());
    h.run(9, destroy(SA, H1), 10, ok());
    let effects = h.settle(10);
    let p = h.project();
    let b_id = created(&effects, b, 0).unwrap();
    let a_id = sole(first_observed(&effects, a));
    assert_eq!(view(&p, a_id).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
}

#[test]
fn s2s3_destroy_other_session_scope_disjoint_domain_survives() {
    let mut h = Hist::qualified();
    let other = h.add_domain(ObjectDomain::reference(9, 1, 1, 1, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let b = h.run_in(other, 1, get_size(SA, H1), 2, ok());
    let b_effects = h.settle_in(other, 2);
    h.run(5, destroy(SA, H1), 6, ok());
    h.settle(6);
    let p = h.project();
    let b_id = sole(first_observed(&b_effects, b));
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Live,
        "other authority domain"
    );
}

#[test]
fn s2s3_destroy_other_session_scope_overlapping_b_result_is_refused() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, create(SA), 6, ok().result(0, H1));
    let b_seen = h.run(7, get_size(SB, H2), 8, ok());
    let overlapping = h.begin(9, get_size(SB, H2));
    h.run(10, destroy(SA, H1), 11, ok());
    h.done(overlapping, 12, ok());
    let effects = h.settle(12);
    let p = h.project();
    let b_id = sole(first_observed(&effects, b_seen));
    assert_eq!(
        unresolved(&effects, overlapping),
        Some(ObjectGap::OverlapUncertain)
    );
    assert_eq!(
        view(&p, b_id).references,
        1,
        "overlapping result does not join"
    );
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
}

// ---------------------------------------------------------------------------
// creator_close_scope
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum BEvidence {
    Unknown,
    False,
    Conflicted,
    TrueThenSet,
    True,
    CreatedByB,
}
