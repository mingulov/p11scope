
#[test]
fn s2s3_bounded_state_and_redaction_policy_scale_n_and_n_plus_one() {
    // Policy-scale bounds: 4,096 views per instance across 16 instances
    // reach the capture-wide 65,536 object records; then N+1 per instance,
    // capture-wide and for the 4,096-call pending budget.
    let mut model = ObjectSemantics::new();
    let mut ledger = StagingLedger::new();
    let rss_before = crate::discovery::inventory_workload::rss_bytes();
    let mut created_total = 0usize;
    let mut last_cut = BTreeMap::new();
    for instance in 0..16u64 {
        let domain = ObjectDomain::reference(1, 1, 1, 100 + instance, 1);
        model.register_domain(domain).unwrap();
        let mut cut = 0u64;
        let mut bootstrap = Some(RefCut::reference(0));
        let mut raw = 0u64;
        for session in 0..4u64 {
            for _ in 0..1_024 {
                raw += 1;
                cut += 1;
                let token = model
                    .begin(
                        scale_origin(domain, cut, "C_CreateObject", 0x6600 + session, None),
                        &mut ledger,
                    )
                    .expect("within pending budget");
                cut += 1;
                model.complete(token, scale_created(cut, 0x9000_0000 + raw), &mut ledger);
                if raw.is_multiple_of(64) {
                    let prefix = CompleteInputPrefix::reference(
                        domain,
                        RefCut::reference(cut),
                        &[],
                        bootstrap.take(),
                    );
                    created_total += count_created(&model.settle(prefix, &mut ledger));
                }
            }
        }
        last_cut.insert(instance, cut);
        let usage = model.project().usage;
        assert_eq!(usage.pending_calls, 0);
        assert_eq!(usage.object_records, ((instance + 1) * 4_096) as usize);
    }
    assert_eq!(created_total, 65_536, "N capture-wide object records");
    let usage = model.project().usage;
    assert_eq!(usage.object_records, 65_536);
    assert_eq!(usage.live_sessions, 64);
    let rss_full = crate::discovery::inventory_workload::rss_bytes();

    // Per-instance N+1 (instance 0 already holds 4,096 views).
    let domain = ObjectDomain::reference(1, 1, 1, 100, 1);
    let cut = last_cut[&0];
    let token = model
        .begin(
            scale_origin(domain, cut + 1, "C_CreateObject", 0x6600, None),
            &mut ledger,
        )
        .unwrap();
    model.complete(token, scale_created(cut + 2, 0x9100_0001), &mut ledger);
    let effects = model.settle(
        CompleteInputPrefix::reference(domain, RefCut::reference(cut + 2), &[], None),
        &mut ledger,
    );
    assert_eq!(count_created(&effects), 0, "per-instance N+1 refused");

    // Capture-wide N+1 in a fresh instance.
    let domain = ObjectDomain::reference(1, 1, 1, 999, 1);
    model.register_domain(domain).unwrap();
    let token = model
        .begin(
            scale_origin(domain, 1, "C_CreateObject", 0x6600, None),
            &mut ledger,
        )
        .unwrap();
    model.complete(token, scale_created(2, 0x9999_0001), &mut ledger);
    let effects = model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(2),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    assert_eq!(count_created(&effects), 0, "capture-wide N+1 refused");
    assert_eq!(model.project().usage.object_records, 65_536);
    assert!(model.project().gap(ObjectGap::ObjectCapacity) >= 2);

    // Pending N/N+1 at policy scale.
    let domain = ObjectDomain::reference(1, 1, 1, 998, 1);
    model.register_domain(domain).unwrap();
    for cut in 1..=4_096u64 {
        model
            .begin(
                scale_origin(domain, cut, "C_GetObjectSize", 0x6600, Some(0x9000_0001)),
                &mut ledger,
            )
            .expect("N pending");
    }
    assert_eq!(model.project().usage.pending_calls, 4_096);
    assert_eq!(
        model.begin(
            scale_origin(domain, 4_097, "C_GetObjectSize", 0x6600, Some(0x9000_0001)),
            &mut ledger
        ),
        Err(ObjectGap::PendingCapacity)
    );
    let rss_after = crate::discovery::inventory_workload::rss_bytes();
    let estimate = model.state_estimate();
    eprintln!(
        "s2s3 policy-scale state: measured RSS delta {} bytes after 65,536 records \
         ({} bytes after +4,096 pending); estimated occupied {} bytes \
         (object records {}, session records {}, bindings {}, pending {}); \
         the estimate is size_of*len, not allocator evidence",
        rss_full.saturating_sub(rss_before),
        rss_after.saturating_sub(rss_before),
        estimate.occupied_bytes,
        estimate.object_records,
        estimate.session_records,
        estimate.live_bindings,
        estimate.pending_calls,
    );
}

/// Every textual form that would reveal one private word.
fn leaked_forms(word: u64) -> Vec<String> {
    vec![
        format!("{word}"),
        format!("{word:x}"),
        format!("{word:X}"),
        format!("{word:#x}"),
    ]
}

fn assert_no_leak(text: &str, words: &[u64]) {
    for word in words {
        for form in leaked_forms(*word) {
            assert!(
                !text.contains(&form),
                "private word leaked into formatted output"
            );
        }
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_sentinel_canaries() {
    let private = [
        SA,
        SB,
        H1,
        H2,
        PHKEY_SENTINEL,
        0xC0FF_EE01,
        0xC0FF_EE02,
        0xC0FF_EE03,
    ];
    let domain = ObjectDomain::reference(0xC0FF_EE01, 0xC0FF_EE02, 0xC0FF_EE03, 1, 1);
    let mut h = Hist::qualified();
    let dom = h.add_domain(domain, true);
    h.run_in(
        dom,
        1,
        open_in(SlotScope::reference_known(0xC0FF_EE02, 7)),
        2,
        ok().session_out(SA),
    );
    h.run_in(dom, 3, create(SA), 4, ok().result(0, H1));
    h.run_in(
        dom,
        5,
        call("C_DeriveKey")
            .on(SA)
            .input(0, H1)
            .mech(MechanismEvidence::Value(SSL3_KEY_MATERIAL)),
        6,
        ok().result(0, PHKEY_SENTINEL),
    );
    h.run_in(
        dom,
        7,
        call("C_GenerateKeyPair").on(SA),
        8,
        ok().result(0, H2).result(1, H2),
    );
    h.run_in(
        dom,
        9,
        get_size(SB, H2),
        10,
        rv(CkRv::SESSION_HANDLE_INVALID),
    );
    let dup = h.try_begin_in(dom, 9, get_size(SB, H2));
    let mut text = String::new();
    text.push_str(&format!("{dup:?}"));
    let effects = h.settle_in(dom, 10);
    let invalidated = h.model.invalidate(
        AffectedScope::Session(domain, sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let projection = h.project();
    let origin = h.origin(dom, 11, &get_size(SA, H1).input(1, H2));
    let fact = CompletedFact {
        cut: RefCut::reference(12),
        end_ns: 1,
        rv: 0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [
            ResultSlot::Handle(obj(H1)),
            ResultSlot::Handle(obj(PHKEY_SENTINEL)),
        ],
        session_out: HandleInput::Value(sess(SB)),
        found: FindResult::handles(&[obj(H1), obj(H2)]),
        attributes: None,
        thread: 12,
    };
    for form in [
        format!("{effects:?}"),
        format!("{effects:#?}"),
        format!("{invalidated:?}"),
        format!("{projection:?}"),
        format!("{projection:#?}"),
        format!("{projection:x?}"),
        format!("{:?}", h.model),
        format!("{:#?}", h.model),
        format!("{origin:?}"),
        format!("{fact:?}"),
        format!("{:?}", AffectedScope::Session(domain, sess(SB))),
        format!(
            "{:?}",
            CompleteInputPrefix::reference(
                domain,
                RefCut::reference(0xC0FF_EE03),
                &[CallKey::reference(0xC0FF_EE03)],
                None
            )
        ),
    ] {
        text.push_str(&form);
    }
    assert_no_leak(&text, &private);
    assert!(text.contains("object#"), "public IDs remain visible");
}

// ---------------------------------------------------------------------------
// Review regressions (Task 2 review round 1). Each trace is the reviewer's.
// ---------------------------------------------------------------------------

/// C1: a proof void must reject snapshots whose begin was already applied.
#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_void_rejects_applied_snapshots() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let c1 = h.begin(3, call("C_FindObjects").on(SB));
    let c0 = h.begin(4, create(SA));
    h.done(c1, 5, ok().found(&[H1]));
    h.settle(5);
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    h.run(6, close(SB), 7, ok());
    h.done(c0, 8, ok().result(0, H2));
    let e8 = h.settle(8);
    assert!(
        first_observed(&e8, c1).is_empty(),
        "a snapshot taken before the void cannot publish"
    );
    let p = h.project();
    assert!(p.objects.is_empty());
    assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    h.rebootstrap(0, 9);
    let g = h.run(10, get_size(SB, H1), 11, ok());
    let e11 = h.settle(11);
    let v = sole(first_observed(&e11, g));
    let p = h.project();
    assert_eq!(p.objects.len(), 1, "no view survives from the voided era");
    assert_eq!(view(&p, v).references, 1);
    assert_eq!(
        p.session(view(&p, v).session).unwrap().origin,
        SessionOrigin::FirstObserved
    );
}

/// C2: boundary calls on an unknown/unreadable session widen uncertainty.
fn unknown_session_boundary(boundary: Call, done: Done) -> Lifetime {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run(3, get_size(SA, H1), 4, ok());
    h.run(5, boundary, 6, done);
    let e = h.settle(6);
    let id = sole(first_observed(&e, seen));
    view(&h.project(), id).lifetime
}

#[test]
fn s2s3_destroy_other_session_scope_unknown_session_boundaries_widen() {
    let unreadable = |c: Call| {
        let mut c = c;
        c.session = HandleInput::Unreadable;
        c
    };
    for (label, boundary, done) in [
        (
            "destroy GENERAL_ERROR",
            destroy(SB, H1),
            rv(CkRv::GENERAL_ERROR),
        ),
        (
            "destroy DEVICE_REMOVED",
            destroy(SB, H1),
            rv(CkRv::DEVICE_REMOVED),
        ),
        ("destroy PENDING", destroy(SB, H1), rv(CkRv::PENDING)),
        ("close GENERAL_ERROR", close(SB), rv(CkRv::GENERAL_ERROR)),
        ("close DEVICE_REMOVED", close(SB), rv(CkRv::DEVICE_REMOVED)),
        ("logout PENDING", call("C_Logout").on(SB), rv(CkRv::PENDING)),
        ("unreadable-session close", unreadable(close(SB)), ok()),
        (
            "unreadable-session destroy",
            unreadable(destroy(SB, H1)),
            ok(),
        ),
    ] {
        assert!(
            matches!(
                unknown_session_boundary(boundary, done),
                Lifetime::Retired(_)
            ),
            "{label}: possibly affected compatible views become uncertain"
        );
    }
    assert_eq!(
        unknown_session_boundary(destroy(SB, H1), rv(CkRv::FUNCTION_FAILED)),
        Lifetime::Live,
        "an ordinary failure stays a no-effect control"
    );
}

/// I1: removal/corruption return values on ordinary calls.
fn i1_case(code: CkRv) -> (ObjectProjection, ObjectId, ObjectId, ObjectId) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let a = h.run(7, get_size(SA, H1), 8, ok());
    let b = h.run(9, get_size(SB, H2), 10, ok());
    let c = h.run(11, get_size(SC, H3), 12, ok());
    h.run(13, sign_init(SA, H1), 14, rv(code));
    let e = h.settle(14);
    let ids = (
        sole(first_observed(&e, a)),
        sole(first_observed(&e, b)),
        sole(first_observed(&e, c)),
    );
    (h.project(), ids.0, ids.1, ids.2)
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_removal_return_values() {
    for code in [
        CkRv::DEVICE_REMOVED,
        CkRv::TOKEN_NOT_PRESENT,
        CkRv::DEVICE_ERROR,
    ] {
        let (p, a, b, c) = i1_case(code);
        assert_eq!(
            view(&p, a).lifetime,
            Lifetime::Retired(ObjectGap::DeviceLoss)
        );
        assert_eq!(
            view(&p, b).lifetime,
            Lifetime::Retired(ObjectGap::DeviceLoss)
        );
        assert_eq!(view(&p, c).lifetime, Lifetime::Live, "proven other slot");
        assert_eq!(
            p.session(view(&p, a).session).unwrap().state,
            SessionState::Ended(ObjectGap::DeviceLoss)
        );
        assert_eq!(
            p.session(view(&p, c).session).unwrap().state,
            SessionState::Live
        );
    }
    let (p, a, b, c) = i1_case(CkRv::GENERAL_ERROR);
    assert_eq!(
        view(&p, a).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    assert_eq!(
        view(&p, b).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    assert_eq!(view(&p, c).lifetime, Lifetime::Live);
    let (p, a, _, c) = i1_case(CkRv::CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(
        view(&p, a).attribution,
        Attribution::Downgraded(ObjectGap::UnseenFinalize),
        "an unseen finalize contradicts the domain's proof"
    );
    assert!(matches!(view(&p, c).lifetime, Lifetime::Retired(_)));
}

/// I3: unrepresentable begins void proof; exact duplicates stay no-ops.
#[test]
fn s2s3_stale_origin_and_dependency_fences_unrepresentable_begin_voids_proof() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let _pending = h.begin(5, get_size(SA, H1));
    assert_eq!(
        h.try_begin_in(0, 5, get_size(SA, H1)),
        Err(ObjectGap::DuplicateCall)
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Valid,
        "an exact duplicate of an admitted key is a no-op"
    );
    let mut colliding = h.origin(0, 5, &get_size(SA, H1));
    colliding.key = CallKey::reference(99);
    assert_eq!(
        h.model.begin(colliding, &mut h.ledger),
        Err(ObjectGap::MalformedFact)
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::MalformedFact)
    );

    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let mut late = h.origin(0, 2, &get_size(SA, H1));
    late.key = CallKey::reference(77);
    assert_eq!(
        h.model.begin(late, &mut h.ledger),
        Err(ObjectGap::ClosedFrontier)
    );
    let p = h.project();
    assert_eq!(
        view(&p, id).attribution,
        Attribution::Downgraded(ObjectGap::ClosedFrontier)
    );
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::ClosedFrontier)
    );
}

/// I4: a tombstone that cannot be stored ends the session; a cleared
/// tombstone's charge is not refunded before its clearing settles.
#[test]
fn s2s3_bounded_state_and_redaction_tombstone_capacity() {
    let full = ObjectLimits {
        views_per_instance: 1,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(full);
    let open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_GenerateKeyPair").on(SA),
        6,
        ok().result(0, H3).result(1, H3),
    );
    let e = h.settle(6);
    let session = opened(&e, open).unwrap();
    assert_eq!(
        h.project().session(session).unwrap().state,
        SessionState::Ended(ObjectGap::ObjectCapacity),
        "an unstorable fence ends the affected session"
    );

    let two = ObjectLimits {
        views_per_instance: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(two);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_GenerateKeyPair").on(SA),
        6,
        ok().result(0, H3).result(1, H3),
    );
    h.run(7, destroy(SA, H3), 8, ok());
    let found = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&[H4]));
    let e = h.settle(10);
    assert!(
        first_observed(&e, found).is_empty(),
        "a tombstone cleared in this replay is not refunded before its clearing settles"
    );
    assert_eq!(unresolved(&e, found), Some(ObjectGap::ObjectCapacity));
}

/// I5: an invalid-handle return ends only the argument it names.
#[test]
fn s2s3_destroy_other_session_scope_invalid_handle_names_its_argument() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let mut k = Vec::new();
    for (b, raw) in [(3, H1), (5, H2), (7, H3), (9, H4), (11, H5), (13, H6)] {
        k.push(h.run(b, call("C_GenerateKey").on(SA), b + 1, ok().result(0, raw)));
    }
    let wrap = |w: u64, key: u64| call("C_WrapKey").on(SA).input(0, w).input(1, key);
    h.run(15, wrap(H1, H2), 16, rv(CkRv::KEY_HANDLE_INVALID));
    h.run(
        17,
        call("C_SetOperationState").on(SA).input(0, H3).input(1, H4),
        18,
        rv(CkRv::KEY_HANDLE_INVALID),
    );
    h.run(19, wrap(H5, H6), 20, rv(CkRv::WRAPPING_KEY_HANDLE_INVALID));
    let e = h.settle(20);
    let p = h.project();
    let life = |i: usize| view(&p, created(&e, k[i], 0).unwrap()).lifetime;
    assert_eq!(
        life(0),
        Lifetime::Live,
        "the valid wrapping key keeps access"
    );
    assert_eq!(life(1), Lifetime::AccessEnded(ObjectGap::InvalidHandle));
    assert_eq!(
        life(2),
        Lifetime::Retired(ObjectGap::InvalidHandle),
        "ambiguous input"
    );
    assert_eq!(
        life(3),
        Lifetime::Retired(ObjectGap::InvalidHandle),
        "ambiguous input"
    );
    assert_eq!(life(4), Lifetime::AccessEnded(ObjectGap::InvalidHandle));
    assert_eq!(life(5), Lifetime::Live);
}

/// M5: session-ID exhaustion refuses, never wraps.
#[test]
fn s2s3_bounded_state_and_redaction_session_id_exhaustion() {
    let limits = ObjectLimits {
        max_session_id: 1,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    let a = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let b = h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let e = h.settle(4);
    assert!(opened(&e, a).is_some());
    assert_eq!(opened(&e, b), None);
    assert_eq!(unresolved(&e, b), Some(ObjectGap::IdExhausted));
    assert_eq!(h.project().sessions.len(), 1);
}

/// M6: null-mechanism cancellation from entry evidence; inconsistent
/// entry/return evidence makes no key association.
#[test]
fn s2s3_null_mechanism_init_cancel_entry_evidence_and_inconsistency() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let entry_only = h.run(3, sign_init(SA, H2).mech(MechanismEvidence::Null), 4, ok());
    let null_then_value = h.run(
        5,
        sign_init(SA, H3).mech(MechanismEvidence::Null),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let value_then_null = h.run(
        7,
        sign_init(SA, H4).mech(MechanismEvidence::Value(ECDSA)),
        8,
        ok().mech(MechanismEvidence::Null),
    );
    let e = h.settle(8);
    for t in [entry_only, null_then_value, value_then_null] {
        assert!(first_observed(&e, t).is_empty(), "no key-B association");
    }
    let p = h.project();
    assert!(p.objects.is_empty());
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 1);
    assert_eq!(p.gap(ObjectGap::InconsistentMechanism), 2);
}

/// M7: a refused begin is an in-flight fence; a lost terminal outcome with
/// an upper-bound cut releases fences so proof can resume.
#[test]
fn s2s3_stale_origin_and_dependency_fences_refused_begin_blocks_bootstrap() {
    let limits = ObjectLimits {
        pending_calls: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let c = h.begin(3, create(SA));
    assert_eq!(
        h.try_begin_in(0, 5, get_size(SA, H9)),
        Err(ObjectGap::PendingCapacity)
    );
    h.done(c, 4, ok().result(0, H1));
    h.settle(4);
    h.rebootstrap(0, 6);
    h.settle(6);
    let early = h.run(7, create(SA), 8, ok().result(0, H2));
    let e = h.settle(8);
    assert_eq!(
        created(&e, early, 0),
        None,
        "the refused call may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(9)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 10);
    h.settle(10);
    let later = h.run(11, create(SA), 12, ok().result(0, H3));
    let e = h.settle(12);
    assert!(
        created(&e, later, 0).is_some(),
        "proof resumes above the bound"
    );

    // A begin refused by contradiction is also a real call that may still
    // be running: ClosedFrontier (a new key at or below the frontier).
    let mut late = h.origin(0, 3, &get_size(SA, H9));
    late.key = CallKey::reference(1_003);
    assert_eq!(
        h.model.begin(late, &mut h.ledger),
        Err(ObjectGap::ClosedFrontier)
    );
    h.rebootstrap(0, 13);
    h.settle(13);
    let blocked = h.run(14, create(SA), 15, ok().result(0, H4));
    let e = h.settle(15);
    assert_eq!(
        created(&e, blocked, 0),
        None,
        "a ClosedFrontier begin may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(16)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 17);
    h.settle(17);
    let resumed = h.run(18, create(SA), 19, ok().result(0, H5));
    let e = h.settle(19);
    assert!(created(&e, resumed, 0).is_some(), "bounded, proof resumes");

    // MalformedFact: a new key colliding with an occupied cut.
    let occupant = h.begin(20, get_size(SA, H9));
    let mut clash = h.origin(0, 20, &get_size(SA, H9));
    clash.key = CallKey::reference(1_020);
    assert_eq!(
        h.model.begin(clash, &mut h.ledger),
        Err(ObjectGap::MalformedFact)
    );
    h.done(occupant, 21, ok());
    h.rebootstrap(0, 22);
    h.settle(22);
    let blocked = h.run(23, create(SA), 24, ok().result(0, H6));
    let e = h.settle(24);
    assert_eq!(
        created(&e, blocked, 0),
        None,
        "a colliding begin may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(25)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 26);
    h.settle(26);
    let resumed = h.run(27, create(SA), 28, ok().result(0, H7));
    let e = h.settle(28);
    assert!(created(&e, resumed, 0).is_some(), "bounded, proof resumes");
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_lost_outcome_releases_ticket() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let stuck = h.begin(3, create(SA));
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    h.rebootstrap(0, 4);
    let refused = h.settle(4);
    assert!(refused.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::BootstrapRefused
    }));
    h.model.outcome_lost(
        LostOutcome::Ticket(stuck, RefCut::reference(5)),
        &mut h.ledger,
    );
    for (_, completion, _) in h.domains[0].1.calls.values_mut() {
        if completion.is_none() {
            *completion = Some(5);
        }
    }
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "the pending slot is freed"
    );
    h.rebootstrap(0, 6);
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    let e = h.settle(8);
    assert!(created(&e, x, 0).is_some());
    assert!(h.project().gap(ObjectGap::OutcomeLost) >= 1);
}

// ---------------------------------------------------------------------------
// Review round 2 regressions.
// ---------------------------------------------------------------------------

/// Minor 1: the proof generation never wraps; exhaustion ends the domain.
#[test]
fn s2s3_bounded_state_and_redaction_proof_generation_never_wraps() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.settle(2);
    h.model.exhaust_generation(base_domain());
    h.model.invalidate(
        AffectedScope::Domain(base_domain()),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::DomainEnded),
        "an exhausted proof generation ends the domain instead of wrapping"
    );
    assert!(h.project().gap(ObjectGap::IdExhausted) >= 1);
}

/// Minor 2: a lost-outcome bound below the ticket's own cuts is malformed.
#[test]
fn s2s3_stale_origin_and_dependency_fences_lost_outcome_bound_is_validated() {
    let malformed = |e: &ObjectEffects| {
        e.effects.contains(&ObjectEffect::Gap {
            reason: ObjectGap::MalformedFact,
        })
    };
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let open = h.begin(5, create(SA));
    let before = h.project().usage.pending_calls;
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(open, RefCut::reference(4)),
        &mut h.ledger,
    );
    assert!(malformed(&e), "a bound below the begin is rejected");
    assert_eq!(h.project().usage.pending_calls, before, "ticket kept");
    let done = h.begin(7, create(SA));
    h.done(done, 9, ok().result(0, H2));
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(done, RefCut::reference(8)),
        &mut h.ledger,
    );
    assert!(malformed(&e), "a bound below the completion is rejected");
    assert_eq!(h.project().usage.pending_calls, before + 1, "ticket kept");
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(open, RefCut::reference(10)),
        &mut h.ledger,
    );
    assert!(!malformed(&e));
    assert_eq!(h.project().usage.pending_calls, before, "released");
}

/// Minor 4: conservative return-value escalation applies even to an end
/// whose begin was unqualified (it straddles the bootstrap).
fn straddle(code: CkRv) -> (ObjectProjection, ObjectId) {
    let mut h = Hist::unqualified();
    let straddler = h.begin(1, sign_init(SB, H9));
    h.rebootstrap(0, 2);
    let seen = h.run(3, get_size(SA, H1), 4, ok());
    h.done(straddler, 5, rv(code));
    let e = h.settle(5);
    let id = sole(first_observed(&e, seen));
    (h.project(), id)
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_straddling_end_escalates() {
    let (p, id) = straddle(CkRv::DEVICE_REMOVED);
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::DeviceLoss),
        "a straddling removal still ends the compatible scope"
    );
    assert_eq!(
        p.session(view(&p, id).session).unwrap().state,
        SessionState::Ended(ObjectGap::DeviceLoss)
    );
    let (p, id) = straddle(CkRv::GENERAL_ERROR);
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    let (p, id) = straddle(CkRv::CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(
        view(&p, id).attribution,
        Attribution::Downgraded(ObjectGap::UnseenFinalize)
    );
    let (p, id) = straddle(CkRv::FUNCTION_FAILED);
    assert_eq!(view(&p, id).lifetime, Lifetime::Live, "ordinary control");
}
