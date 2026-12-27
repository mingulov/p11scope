
/// Minor 3 / lifetime caps: create->destroy churn far beyond the caps keeps
/// publishing; occupancy stays bounded and IDs are never reused.
fn churn(limits: ObjectLimits, cycles: u64) -> (ObjectSemantics, Vec<ObjectId>, usize) {
    let domain = base_domain();
    let origin = |cut: u64,
                  function: &str,
                  session: HandleInput<SessionHandle>,
                  input: HandleInput<ObjectHandle>,
                  scope: SlotScope| OriginFact {
        domain,
        cut: RefCut::reference(cut),
        key: CallKey::reference(cut),
        entry_ns: cut,
        function: fid(function),
        session,
        inputs: [input, HandleInput::Absent],
        requested: [None, None],
        entry_mechanism: MechanismEvidence::NotCaptured,
        scope,
        entry_output: OutputEvidence::NotCaptured,
        thread: cut,
    };
    let completed =
        |cut: u64, result: ResultSlot, session_out: HandleInput<SessionHandle>| CompletedFact {
            cut: RefCut::reference(cut),
            end_ns: cut,
            rv: CkRv::OK.0,
            return_mechanism: MechanismEvidence::NotCaptured,
            results: [result, ResultSlot::NotCaptured],
            session_out,
            found: FindResult::NotCaptured,
            attributes: None,
            thread: cut,
        };
    let prefix = |cut: u64, bootstrap: Option<u64>| {
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(cut),
            &[],
            bootstrap.map(RefCut::reference),
        )
    };
    let sa = HandleInput::Value(sess(SA));
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    model.register_domain(domain).unwrap();
    let open = model
        .begin(
            origin(
                1,
                "C_OpenSession",
                HandleInput::Absent,
                HandleInput::Absent,
                slot(SLOT1),
            ),
            &mut ledger,
        )
        .unwrap();
    model.complete(open, completed(2, ResultSlot::NotCaptured, sa), &mut ledger);
    model.settle(prefix(2, Some(0)), &mut ledger);
    let mut ids = Vec::new();
    let mut peak = 0;
    for i in 0..cycles {
        let b = 3 + 4 * i;
        let c = model
            .begin(
                origin(
                    b,
                    "C_CreateObject",
                    sa,
                    HandleInput::Absent,
                    SlotScope::Unknown,
                ),
                &mut ledger,
            )
            .unwrap();
        model.complete(
            c,
            completed(b + 1, ResultSlot::Handle(obj(H1)), HandleInput::Absent),
            &mut ledger,
        );
        let d = model
            .begin(
                origin(
                    b + 2,
                    "C_DestroyObject",
                    sa,
                    HandleInput::Value(obj(H1)),
                    SlotScope::Unknown,
                ),
                &mut ledger,
            )
            .unwrap();
        model.complete(
            d,
            completed(b + 3, ResultSlot::NotCaptured, HandleInput::Absent),
            &mut ledger,
        );
        let e = model.settle(prefix(b + 3, None), &mut ledger);
        ids.push(created(&e, c, 0).expect("churn keeps publishing new IDs"));
        if i % 64 == 0 || i + 1 == cycles {
            let usage = model.project().usage;
            assert!(usage.object_records <= limits.views_per_instance);
            assert!(usage.object_records <= limits.object_records);
            peak = peak.max(usage.object_records);
        }
    }
    (model, ids, peak)
}

#[test]
fn s2s3_bounded_state_and_redaction_churn_prunes_settled_records() {
    let limits = ObjectLimits {
        views_per_instance: 4,
        object_records: 6,
        ..ObjectLimits::policy()
    };
    let (model, ids, peak) = churn(limits, 200);
    assert!(
        ids.windows(2).all(|w| w[0] < w[1]),
        "IDs never reused after pruning"
    );
    let usage = model.project().usage;
    assert_eq!(usage.lifetime_objects, 200);
    assert!(usage.pruned_objects >= 196);
    assert!(peak <= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_churn_at_policy_caps() {
    let (model, ids, peak) = churn(ObjectLimits::policy(), 10_000);
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let usage = model.project().usage;
    assert_eq!(usage.lifetime_objects, 10_000);
    assert!(usage.object_records <= 4_096 && peak <= 4_096);
    assert!(usage.pruned_objects >= 10_000 - 4_096);
}

/// Pruning never removes a fence that can still be needed.
#[test]
fn s2s3_bounded_state_and_redaction_pruning_keeps_needed_fences() {
    // A live tombstone survives churn-driven pruning; its dependent still
    // gets DependencyBroken.
    let limits = ObjectLimits {
        views_per_instance: 4,
        object_records: 6,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H3).result(1, H3),
    );
    h.settle(4);
    for i in 0..20 {
        let b = 5 + 4 * i;
        let c = h.run(b, create(SA), b + 1, ok().result(0, H1));
        h.run(b + 2, destroy(SA, H1), b + 3, ok());
        let e = h.settle(b + 3);
        assert!(created(&e, c, 0).is_some(), "churn keeps publishing");
    }
    let dep = h.run(85, get_size(SA, H3), 86, ok());
    let e = h.settle(86);
    assert!(first_observed(&e, dep).is_empty());
    assert_eq!(unresolved(&e, dep), Some(ObjectGap::DependencyBroken));
    assert_eq!(h.project().usage.tombstones, 1);

    // A retired view whose straddling ticket has not settled is not pruned,
    // even under capture-wide pressure from another domain.
    let limits = ObjectLimits {
        object_records: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let id1 = created(&h.settle(6), a, 0).unwrap();
    let x = h.begin(7, get_size(SA, H1));
    h.run(8, destroy(SB, H5), 9, ok());
    let y = h.begin(10, call("C_FindObjects").on(SB));
    h.done(x, 11, ok());
    h.settle(11);
    assert_eq!(
        view(&h.project(), id1).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SC));
    let p1 = h.run_in(other, 3, create(SC), 4, ok().result(0, H2));
    let e = h.settle_in(other, 4);
    assert_eq!(created(&e, p1, 0), None, "nothing prunable yet");
    assert!(
        h.project().objects.iter().any(|v| v.id == id1),
        "an unsettled straddler keeps the retired view"
    );
    h.done(y, 12, ok().found(&[]));
    let e = h.settle(12);
    assert!(unresolved(&e, x).is_some(), "the dependent never joins");
    let p2 = h.run_in(other, 5, create(SC), 6, ok().result(0, H2));
    let e = h.settle_in(other, 6);
    let fresh = created(&e, p2, 0).expect("settled records are now prunable");
    assert!(fresh > id1, "IDs never reused");
    assert!(h.project().objects.iter().all(|v| v.id != id1));
}

// ---------------------------------------------------------------------------
// Domain-record pruning (controller ruling: no lifetime domain cap).
// ---------------------------------------------------------------------------

fn churn_domain(n: u64) -> ObjectDomain {
    ObjectDomain::reference(1, 1, 1, 10_000 + n, 1)
}

/// One short-lived process: open, create, settle, then an exec boundary
/// ends the domain. Returns the created view.
fn short_lived(
    model: &mut ObjectSemantics,
    domain: ObjectDomain,
    ledger: &mut StagingLedger,
) -> Option<ObjectId> {
    let origin =
        |cut: u64, function: &str, session: HandleInput<SessionHandle>, scope| OriginFact {
            domain,
            cut: RefCut::reference(cut),
            key: CallKey::reference(cut),
            entry_ns: cut,
            function: fid(function),
            session,
            inputs: [HandleInput::Absent, HandleInput::Absent],
            requested: [None, None],
            entry_mechanism: MechanismEvidence::NotCaptured,
            scope,
            entry_output: OutputEvidence::NotCaptured,
            thread: cut,
        };
    let completed = |cut: u64, result: ResultSlot, session_out| CompletedFact {
        cut: RefCut::reference(cut),
        end_ns: cut,
        rv: CkRv::OK.0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [result, ResultSlot::NotCaptured],
        session_out,
        found: FindResult::NotCaptured,
        attributes: None,
        thread: cut,
    };
    let sa = HandleInput::Value(sess(SA));
    let open = model
        .begin(
            origin(1, "C_OpenSession", HandleInput::Absent, slot(SLOT1)),
            &mut *ledger,
        )
        .ok()?;
    model.complete(
        open,
        completed(2, ResultSlot::NotCaptured, sa),
        &mut *ledger,
    );
    let create = model
        .begin(
            origin(3, "C_CreateObject", sa, SlotScope::Unknown),
            &mut *ledger,
        )
        .ok()?;
    model.complete(
        create,
        completed(4, ResultSlot::Handle(obj(H1)), HandleInput::Absent),
        &mut *ledger,
    );
    let effects = model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(4),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut *ledger,
    );
    model.invalidate(AffectedScope::Domain(domain), ObjectGap::Exec, &mut *ledger);
    created(&effects, create, 0)
}

fn domain_churn(limits: ObjectLimits, domains: u64) -> (ObjectSemantics, Vec<ObjectId>) {
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    let mut ids = Vec::new();
    for n in 0..domains {
        let domain = churn_domain(n);
        model
            .register_domain(domain)
            .expect("ended domains are reclaimed under the cap");
        ids.push(short_lived(&mut model, domain, &mut ledger).expect("new domains keep working"));
        if n % 256 == 0 || n + 1 == domains {
            assert!(model.project().usage.domains <= limits.instances);
        }
    }
    (model, ids)
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_churn_small_caps() {
    let limits = ObjectLimits {
        instances: 4,
        ..ObjectLimits::policy()
    };
    let (model, ids) = domain_churn(limits, 100);
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "IDs never reused");
    let usage = model.project().usage;
    assert!(usage.domains <= 4);
    assert!(usage.pruned_domains >= 96);
    assert!(usage.object_records <= 4 && usage.session_records <= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_churn_at_policy_caps() {
    let (model, ids) = domain_churn(ObjectLimits::policy(), 10_000);
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let usage = model.project().usage;
    assert!(usage.domains <= 4_096);
    assert!(usage.pruned_domains >= 10_000 - 4_096);
}

#[test]
fn s2s3_bounded_state_and_redaction_unknown_and_pruned_domains_fail_closed() {
    let limits = ObjectLimits {
        instances: 2,
        ..ObjectLimits::policy()
    };
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    let refused_begin =
        |model: &mut ObjectSemantics, domain: ObjectDomain, ledger: &mut StagingLedger| {
            model.begin(
                OriginFact {
                    domain,
                    cut: RefCut::reference(50),
                    key: CallKey::reference(50),
                    entry_ns: 50,
                    function: fid("C_GetObjectSize"),
                    session: HandleInput::Value(sess(SA)),
                    inputs: [HandleInput::Value(obj(H1)), HandleInput::Absent],
                    requested: [None, None],
                    entry_mechanism: MechanismEvidence::NotCaptured,
                    scope: SlotScope::Unknown,
                    entry_output: OutputEvidence::NotCaptured,
                    thread: 50,
                },
                &mut *ledger,
            )
        };
    // A never-registered domain is never created implicitly.
    let stranger = churn_domain(77);
    assert_eq!(
        refused_begin(&mut model, stranger, &mut ledger),
        Err(ObjectGap::UnknownDomain)
    );
    let e = model.settle(
        CompleteInputPrefix::reference(
            stranger,
            RefCut::reference(60),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::UnknownDomain
    }));
    assert_eq!(model.project().usage.domains, 0, "no fresh domain");

    // Two short-lived domains end; a third registration prunes them.
    let (a, b, c) = (churn_domain(1), churn_domain(2), churn_domain(3));
    for d in [a, b] {
        model.register_domain(d).unwrap();
        short_lived(&mut model, d, &mut ledger).unwrap();
    }
    model.register_domain(c).unwrap();
    let live = short_lived(&mut model, c, &mut ledger);
    assert!(live.is_some());
    let before = model.project();
    assert_eq!(before.usage.pruned_domains, 2);

    // Late facts for a pruned domain: refused, counted, no state, no join.
    assert_eq!(
        refused_begin(&mut model, a, &mut ledger),
        Err(ObjectGap::DomainPruned)
    );
    let e = model.settle(
        CompleteInputPrefix::reference(a, RefCut::reference(60), &[], Some(RefCut::reference(55))),
        &mut ledger,
    );
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DomainPruned
    }));
    assert!(!e.effects.iter().any(|x| matches!(
        x,
        ObjectEffect::Created { .. } | ObjectEffect::FirstObserved { .. }
    )));
    model.invalidate(AffectedScope::Domain(a), ObjectGap::Loss, &mut ledger);
    model.invalidate(
        AffectedScope::Session(a, sess(SA)),
        ObjectGap::Loss,
        &mut ledger,
    );
    let e = model.outcome_lost(LostOutcome::Refused(a, RefCut::reference(70)), &mut ledger);
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DomainPruned
    }));
    assert_eq!(model.register_domain(a), Err(ObjectGap::DomainPruned));
    let after = model.project();
    assert_eq!(after.usage.domains, before.usage.domains);
    assert_eq!(after.objects.len(), before.objects.len());
    assert_eq!(after.sessions.len(), before.sessions.len());
    assert!(after.gap(ObjectGap::DomainPruned) >= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_with_pending_ticket_is_kept() {
    let limits = ObjectLimits {
        instances: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let pending = h.begin(3, create(SA));
    // An ended domain is reclaimed; the held domain with a ticket is not.
    let ended = churn_domain(1);
    h.model.register_domain(ended).unwrap();
    short_lived(&mut h.model, ended, &mut h.ledger).unwrap();
    let next = churn_domain(2);
    assert_eq!(h.model.register_domain(next), Ok(()));
    assert_eq!(
        h.model.register_domain(churn_domain(3)),
        Err(ObjectGap::InstanceCapacity),
        "a domain with a pending ticket is never pruned"
    );
    h.done(pending, 4, ok().result(0, H1));
    let e = h.settle(4);
    assert!(
        created(&e, pending, 0).is_some(),
        "the held domain still joins"
    );
}

// ---------------------------------------------------------------------------
// initialize_era (6.07a P4: owner-approved 2026-10-29, merged P4-M1…M6)
// ---------------------------------------------------------------------------

fn init_call() -> Call {
    call("C_Initialize")
}

#[test]
fn s2s3_initialize_first_mint_qualifies_follow_ons() {
    // P4-M3 case (i): a qualified OK on a held, never-initialized,
    // unended domain with independent birth custody mints the era;
    // later begins qualify. A birth bootstrap alone is not a live era.
    let mut h = Hist::qualified();
    let init = h.run(1, init_call(), 2, ok());
    let effects = h.settle(2);
    assert!(
        unresolved(&effects, init).is_none(),
        "the mint publishes no refusal"
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the first success never contradicts"
    );
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    let id = created(&effects, x, 0).expect("post-mint creation qualifies");
    assert_eq!(view(&h.project(), id).lifetime, Lifetime::Live);
    // Twin: success itself is not journal authority — an unqualified
    // OK (no independent birth custody) mints nothing.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None);
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_already_is_benign_noop() {
    // P4-M4: ALREADY_INITIALIZED confirms the live era — no mint, no
    // end, no void, no contradiction.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, init_call(), 6, rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    let p = h.project();
    assert_eq!(view(&p, id).lifetime, Lifetime::Live);
    assert!(p.sessions.iter().any(|s| s.state == SessionState::Live));
    assert!(
        effects.effects.iter().all(|effect| !matches!(
            effect,
            ObjectEffect::Downgraded { .. }
                | ObjectEffect::Unresolved { .. }
                | ObjectEffect::Gap { .. }
        )),
        "ALREADY disturbs nothing"
    );
    // ... and mints nothing on a pristine domain.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED));
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None, "ALREADY mints no era");
}

#[test]
fn s2s3_initialize_failed_reinit_mints_nothing() {
    // P4-M4: a failed Initialize on a fresh era domain mints nothing.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, call("C_Finalize"), 4, ok());
    h.settle(4);
    let era = h.add_domain(ObjectDomain::reference(1, 1, 1, 1, 2), false);
    h.run_in(era, 1, init_call(), 2, rv(CkRv::FUNCTION_FAILED));
    h.settle_in(era, 2);
    let x = h.run_in(era, 3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle_in(era, 4);
    assert_eq!(
        created(&effects, x, 0),
        None,
        "failed re-init mints nothing"
    );
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_finalize_reinit_split() {
    // P4-M3 case (ii): post-Finalize, a qualified OK on the fresh
    // sealed era domain mints the new era; handle-value reuse across
    // eras never merges identities. Reference-model split only: the
    // sealed successor issuance path is finding 2 (pending 6.04).
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    let effects = h.settle(8);
    let old = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), old).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    h.run(9, init_call(), 10, ok());
    h.settle(10);
    h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SA));
    let y = h.run(13, create(SA), 14, ok().result(0, H1));
    let effects = h.settle(14);
    let new = created(&effects, y, 0).expect("the new start qualifies its calls");
    assert_ne!(new, old, "handle-value reuse across a restart never merges");
    let p = h.project();
    assert_eq!(
        view(&p, new).origin,
        ViewOrigin::Created(CreationFamily::Create)
    );
    assert_eq!(
        view(&p, old).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize),
        "the old object stays as it was"
    );
    assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0);
}

/// Everything about a restart in one settlement, three times over: each start
/// has an object of its own under the same numbers.
#[test]
fn s2s3_three_restarts_settle_together() {
    let mut h = Hist::qualified();
    let mut made = Vec::new();
    for round in 0..4 {
        let at = round * 10;
        h.run(at + 1, init_call(), at + 2, ok());
        h.run(at + 3, open_in(slot(SLOT1)), at + 4, ok().session_out(SA));
        made.push(h.run(at + 5, create(SA), at + 6, ok().result(0, H1)));
        h.run(at + 7, call("C_Finalize"), at + 8, ok());
    }
    let effects = h.settle(38);
    let ids: std::collections::BTreeSet<_> = made
        .iter()
        .map(|call| created(&effects, *call, 0).expect("an object of this start"))
        .collect();
    assert_eq!(ids.len(), 4);
    let p = h.project();
    for id in ids {
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::AccessEnded(ObjectGap::Finalize)
        );
    }
    assert_eq!(p.gap(ObjectGap::UnseenFinalize), 0);
}

/// A call of another thread is open while the library is restarted. Whatever
/// it answers says nothing about the objects of the new start, and does not
/// take the old ones back.
#[test]
fn s2s3_call_open_across_a_restart_touches_neither_side() {
    let answers = [
        rv(CkRv::CRYPTOKI_NOT_INITIALIZED),
        rv(CkRv::SESSION_HANDLE_INVALID),
        ok().result(0, H1),
    ];
    for (case, answer) in answers.into_iter().enumerate() {
        let mut h = Hist::qualified();
        h.run(1, init_call(), 2, ok());
        h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
        let x = h.run(5, create(SA), 6, ok().result(0, H1));
        let effects = h.settle(6);
        let old = created(&effects, x, 0).unwrap();
        let open = h.begin(7, create(SA));
        h.run(8, call("C_Finalize"), 9, ok());
        h.run(10, init_call(), 11, ok());
        h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
        h.settle(13);
        h.done(open, 14, answer);
        let y = h.run(15, create(SA), 16, ok().result(0, H1));
        let used = h.run(17, sign_init(SA, H1), 18, ok());
        let effects = h.settle(18);
        assert_eq!(created(&effects, open, 0), None, "case {case}");
        let new = created(&effects, y, 0).expect("created after the restart");
        let signed_with: Vec<_> = effects
            .effects
            .iter()
            .filter_map(|effect| match effect {
                ObjectEffect::Referenced { call, object, .. } if *call == used => Some(*object),
                _ => None,
            })
            .collect();
        assert_eq!(signed_with, [new], "case {case}");
        let p = h.project();
        let old = view(&p, old);
        assert_eq!(
            old.lifetime,
            Lifetime::AccessEnded(ObjectGap::Finalize),
            "case {case}"
        );
        assert_eq!(old.attribution, Attribution::Valid, "case {case}");
    }
}

/// Calls made while the library is not started answer so. That is no sign of
/// an end nobody saw: the objects from before keep their history.
#[test]
fn s2s3_not_initialized_after_finalize_is_expected() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    h.run(9, call("C_Finalize"), 10, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    let effects = h.settle(10);
    let old = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), old).attribution, Attribution::Valid);
    // Once it runs again, the same answer means that an end was not seen.
    h.run(11, init_call(), 12, ok());
    h.run(13, get_size(SA, H1), 14, rv(CkRv::CRYPTOKI_NOT_INITIALIZED));
    h.settle(14);
    assert_eq!(h.project().gap(ObjectGap::UnseenFinalize), 1);
}

/// The history before the end had a hole. The end is seen, so the objects of
/// the new start are known again.
#[test]
fn s2s3_restart_after_a_loss_has_objects_of_its_own() {
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let effects = h.settle(6);
    let old = created(&effects, x, 0).unwrap();
    h.model
        .invalidate(AffectedScope::Capture, ObjectGap::OutcomeLost, &mut h.ledger);
    h.rebootstrap(0, 7);
    h.run(8, call("C_Finalize"), 9, ok());
    h.run(10, init_call(), 11, ok());
    h.run(12, open_in(slot(SLOT1)), 13, ok().session_out(SA));
    let y = h.run(14, create(SA), 15, ok().result(0, H1));
    let effects = h.settle(15);
    let new = created(&effects, y, 0).expect("known again");
    assert_ne!(new, old);
}

#[test]
fn s2s3_initialize_duplicate_ok_contradicts() {
    // P4-M5: a genuine second qualified OK while the era is live
    // contradicts — a conforming provider answers ALREADY there, so OK
    // evidences an unseen Finalize or a nonconforming provider. The
    // first success mints; a birth bootstrap alone contradicts nothing.
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the first success mints"
    );
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let before = h.settle(6);
    let id = created(&before, x, 0).unwrap();
    h.run(7, init_call(), 8, ok());
    let effects = h.settle(8);
    assert!(effects.effects.contains(&ObjectEffect::Downgraded {
        object: id,
        reason: ObjectGap::UnseenFinalize
    }));
    assert!(h.project().gap(ObjectGap::UnseenFinalize) >= 1);
    // Post-contradiction proof needs a new bootstrap above the fence.
    let y = h.run(9, create(SA), 10, ok().result(0, H2));
    let effects = h.settle(10);
    assert_eq!(created(&effects, y, 0), None);
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_concurrent_oks_first_mints_second_contradicts() {
    // P4-M5: cut-order-first mints; the concurrent second OK — exempt
    // from mint fencing as a fellow Initialize — then contradicts on
    // the post-mint live era. Both begins carry birth custody.
    let mut h = Hist::qualified();
    let first = h.begin(1, init_call());
    let second = h.begin(2, init_call());
    h.done(first, 4, ok());
    h.done(second, 5, ok());
    let effects = h.settle(5);
    assert!(
        h.project().gap(ObjectGap::UnseenFinalize) >= 1,
        "the second OK contradicts"
    );
    assert!(
        !effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::Downgraded { .. })),
        "a pristine domain has no joins to downgrade"
    );
    // The contradiction voided the mint: follow-ons stay unproven.
    let x = h.run(6, create(SA), 7, ok().result(0, H1));
    let effects = h.settle(7);
    assert_eq!(created(&effects, x, 0), None);
}

#[test]
fn s2s3_initialize_straddler_fenced_publishes_nothing() {
    // P4-M3: pending/straddling calls are fenced at the mint; their
    // pre-split snapshots never publish across it. Birth custody is
    // present — without the fence the straddler would publish.
    let mut h = Hist::qualified();
    let init = h.begin(1, init_call());
    let straddler = h.begin(2, create(SA));
    h.done(init, 4, ok());
    h.done(straddler, 5, ok().result(0, H1));
    let effects = h.settle(5);
    assert_eq!(
        created(&effects, straddler, 0),
        None,
        "the straddler publishes nothing"
    );
    assert_eq!(
        unresolved(&effects, straddler),
        None,
        "a fenced end replays nothing, not even a gap"
    );
    // The era itself is live for post-split begins.
    let x = h.run(6, create(SA), 7, ok().result(0, H2));
    let effects = h.settle(7);
    assert!(
        created(&effects, x, 0).is_some(),
        "post-split begins qualify"
    );
}

#[test]
fn s2s3_initialize_straddler_fence_is_causal() {
    // P4-M3 causal (finding 4): the mint fences straddlers; without the
    // fence the straddler would publish across the split and a delayed
    // removal would damage the successor. Full effect/gap delta plus the
    // real settlement trace; M5 (fence removal) must fail the boundary
    // assertion while the healthy post-boundary control holds.
    use crate::semantics_objects::trace_settlement_for_test;
    let mut h = Hist::qualified();
    let domain = base_domain();
    // Open first so the straddler and remover have a live session to act
    // on; the session itself predates the mint and stays live.
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let init = h.begin(3, init_call());
    let straddler = h.begin(4, create(SA));
    // Delayed removal straddling the mint: begins before the anchor,
    // completes after the successor exists. Its replay would retire
    // the successor view.
    let remover = h.begin(5, destroy(SA, H2));
    h.done(init, 6, ok());
    h.done(straddler, 7, ok().result(0, H1));
    let x = h.begin(8, create(SA));
    h.done(x, 9, ok().result(0, H2));
    h.done(remover, 10, ok());
    let gaps_before = h.project().gap(ObjectGap::BootstrapUnproven);
    let (effects, trace) = trace_settlement_for_test(domain, || h.settle(10));
    // Boundary: the straddler publishes nothing — no Created, no
    // Unresolved, and no new gap. A Gap instead of Unresolved still
    // fails here via the gap delta.
    assert_eq!(
        created(&effects, straddler, 0),
        None,
        "the straddler publishes nothing"
    );
    assert_eq!(
        unresolved(&effects, straddler),
        None,
        "a fenced end replays nothing, not even Unresolved"
    );
    assert_eq!(
        h.project().gap(ObjectGap::BootstrapUnproven),
        gaps_before,
        "a fenced end emits no gap either"
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Created { call, .. } if *call == straddler
        )),
        "no Created effect names the straddler"
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved { call, .. } if *call == straddler
        )),
        "no Unresolved effect names the straddler"
    );
    // The delayed remover also replays nothing: the successor view it
    // names stays Live, never retired or destroyed.
    assert_eq!(
        unresolved(&effects, remover),
        None,
        "the fenced remover replays nothing"
    );
    // Settlement trace: fenced calls replay their pre-mint begins
    // (one non-terminal step each) but no terminal end; the mint and
    // the post-split join replay fully.
    let straddler_begins = trace
        .steps
        .iter()
        .filter(|step| step.call == straddler && !step.terminal)
        .count();
    let straddler_ends = trace
        .steps
        .iter()
        .filter(|step| step.call == straddler && step.terminal)
        .count();
    let remover_begins = trace
        .steps
        .iter()
        .filter(|step| step.call == remover && !step.terminal)
        .count();
    let remover_ends = trace
        .steps
        .iter()
        .filter(|step| step.call == remover && step.terminal)
        .count();
    assert_eq!(
        (straddler_begins, straddler_ends),
        (1, 0),
        "the straddler began before the mint but its end never replays"
    );
    assert_eq!(
        (remover_begins, remover_ends),
        (1, 0),
        "the remover began before the mint but its end never replays"
    );
    assert!(
        trace
            .steps
            .iter()
            .any(|step| step.call == init && step.terminal),
        "the mint end replays"
    );
    assert!(
        trace
            .steps
            .iter()
            .any(|step| step.call == x && step.terminal),
        "the post-split end replays"
    );
    // Healthy post-boundary control: the successor qualifies and stays
    // Live despite the delayed remover naming its handle.
    let id = created(&effects, x, 0).expect("post-split begins qualify");
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Live,
        "the successor survives the fenced remover"
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the mint itself contradicts nothing"
    );
}

#[test]
fn s2s3_initialize_pending_mints_nothing() {
    // P4-M4: PENDING (Initialize is synchronous) mints nothing.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, rv(CkRv::PENDING));
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None, "PENDING mints nothing");
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_late_completion_after_finalize_is_stale() {
    // P4-M6: a pre-finalize Initialize whose completion stages but
    // never replays before the era ends is dropped with the era (no
    // mint, no join, no contradiction); a late re-delivery of its
    // released ticket is refused as stale.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let before = h.settle(4);
    let id = created(&before, x, 0).unwrap();
    let init = h.begin(5, init_call());
    h.run(6, call("C_Finalize"), 7, ok());
    h.done(init, 8, ok());
    h.settle(8);
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the dropped Initialize contradicts nothing"
    );
    let late = h.done(init, 9, ok());
    assert!(late.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize),
        "no resurrection"
    );
}

#[test]
fn s2s3_session_handle_reuse_retires_old_mints_new() {
    // 6.07a: opening over a live session word retires the old
    // incarnation (uncertain: the close was never observed) and
    // mints the new one; old views retire, never silently rebind.
    let mut h = Hist::qualified();
    let first = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let second = h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SA));
    let effects = h.settle(6);
    let s1 = opened(&effects, first).unwrap();
    let s2 = opened(&effects, second).unwrap();
    assert_ne!(s1, s2, "reuse mints a new incarnation");
    let p = h.project();
    assert_eq!(
        p.session(s1).unwrap().state,
        SessionState::Ended(ObjectGap::HandleReuse)
    );
    assert_eq!(p.session(s2).unwrap().state, SessionState::Live);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::HandleReuse),
        "old views retire"
    );
}
