
#[test]
fn object_journal_unbounded_abandonment_releases_model_calls() {
    // I3 (fix6 controller ruling on the fix5 pins: ACCEPTED): a
    // neutral (effect-free S1) unbounded abandonment such as
    // ENTRY_COLLISION on C_Sign disposes per-call with the named
    // outcome_lost gap while the key keeps sealing (owner rules:
    // partial never stop, data always). The disposed call's
    // storage is released, the converted call stays held, and no
    // refusal sticks. Whole-key doom is now mutating-only (see
    // the converted-mutating twin below).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    // One call converts (model holds its ticket); a second, never
    // converted, is then abandoned unboundedly.
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("neutral abandonment disposes per-call, key seals");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success.prefix.settled().is_empty(),
        "the disposed call settles nothing"
    );
    // The converted call stays held; the disposed call releases
    // its staging without touching the held ticket.
    assert_eq!(success.prefix.open_keys().len(), 1);
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed call names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after a neutral abandonment"
    );
    // The key keeps sealing: a later sign on the same key binds
    // (a vacuous reseal at an unchanged frontier waits per seal
    // semantics, so liveness is proved with new history).
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 2);
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "no refusal sticks for a neutral abandonment"
    );
}

#[test]
fn object_journal_converted_neutral_abandonment_disposes_per_call() {
    // Carryover 9 + N2 (fix6 controller ruling on the fix5 pins:
    // ACCEPTED — renamed from
    // object_journal_converted_abandonment_refuses_and_disposes):
    // an unbounded abandonment staged on an already-CONVERTED
    // neutral call releases its model ticket per-call with the
    // named outcome_lost gap while the key keeps sealing (owner
    // rules: partial never stop, data always). Conversion never
    // outruns abandonment authority — the ticket releases — but
    // no refusal sticks for effect-free calls. Whole-key doom is
    // now mutating-only (see the converted-mutating twin below).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 2);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("converted neutral abandonment disposes per-call");
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the converted disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success.prefix.settled().is_empty(),
        "the disposed ticket settles nothing"
    );
    assert!(
        success.prefix.open_keys().is_empty(),
        "the disposed ticket stays released"
    );
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one disposed ticket names one loss gap"
    );
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after disposing its converted abandonment"
    );
    // The key keeps sealing: a later sign on the same key binds.
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live across the later seal"
    );
}

#[test]
fn object_journal_converted_mutating_abandonment_still_dooms() {
    // Fix6 twin of the converted-neutral disposal pin above (same
    // ENTRY_COLLISION reason, same converted shape): a mutating
    // call's abandonment still dooms the whole key (fail closed).
    // Per-call disposal is neutral-only per the fix6 controller
    // ruling.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("converted mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the mutating abandonment keeps its permanent refusal"
    );
}

#[test]
fn object_journal_converted_bounded_abandonment_waits_for_its_bound() {
    // Carryover 9 + N2: a converted call's bounded abandonment
    // without its corroborating return in the frontier waits
    // (BoundNotReady) instead of tainting as a model surprise;
    // the corroborated twin then seals with the bounded loss.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;

    for corroborated in [false, true] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("open converts");
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
        assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        if corroborated {
            scene.ingest_ordinary(ordinary_for(&begin, 0));
            // The fence sits strictly above the corroborated bound,
            // so the frontier must cover it: one pad record.
            let mut pad = ordinary_for(&begin, 0);
            pad.slot = 99;
            scene.ingest_ordinary(pad);
        }
        if corroborated {
            let success = scene.seal(&bootstrap).expect("corroborated bound seals");
            assert!(success.prefix.settled().iter().any(|call| call.abandoned));
        } else {
            let failure = scene
                .seal(&bootstrap)
                .expect_err("uncorroborated converted bound waits");
            assert_eq!(failure.gap, JournalGap::BoundNotReady);
            assert!(
                !scene
                    .adapter
                    .domains.keys
                    .get(&proof.key)
                    .expect("sealed key")
                    .tainted
            );
        }
    }
}

#[test]
fn seal_exit_abandoned_sign_disposes_per_call_and_later_sign_binds() {
    // Fix5: an exit-time unbounded abandonment of a neutral
    // (effect-free S1) call disposes per-call with a named loss
    // gap instead of dooming the whole key: the seal succeeds,
    // the key stays live, and later signs on the same key bind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal(&bootstrap)
        .expect("neutral abandonment disposes per-call, key seals");
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key keeps binding after a neutral abandonment"
    );
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the per-call disposal names its loss gap: {:?}",
        success.effects.effects
    );
    assert!(
        success
            .prefix
            .settled()
            .iter()
            .any(|call| call.function == sign),
        "the healthy sign converts in the same seal"
    );
    // A later sign on the same key binds too.
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live across the later seal"
    );
}

#[test]
fn seal_converted_sign_abandonment_disposes_and_key_continues() {
    // Fix5 converted twin: an unbounded abandonment staged on an
    // already-converted neutral call releases its model ticket
    // per-call (no whole-key doom) while the key keeps sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_Sign", 3);
    let sign = function_id("C_Sign");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let success = scene
        .seal(&bootstrap)
        .expect("converted neutral abandonment disposes per-call");
    assert_eq!(
        scene.model.project().usage.pending_calls,
        1,
        "one ticket released, one converted"
    );
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key stays live after disposing its converted abandonment"
    );
    assert!(
        success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::OutcomeLost
            }
        )),
        "the converted disposal names its loss gap: {:?}",
        success.effects.effects
    );
    scene.ingest(&begin_bytes(1, 3, sign, 0));
    scene
        .seal(&bootstrap)
        .expect("later sign binds on the live key");
}

#[test]
fn seal_exit_abandoned_create_still_dooms_key() {
    // Fix5 guard: an exit-time unbounded abandonment of a
    // mutating call still dooms the whole key (fail closed).
    // Per-call disposal is neutral-only.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the mutating abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_time_doom_keeps_a_sibling_exact_history_on_a_wide_image() {
    // 33 live keys share one image. The doomed key's mutating
    // abandonment refuses it; a live sibling's own exact call (a
    // distinct invocation it alone claims) is the sibling's history:
    // the doom keeps it staged with its custody, however wide the
    // image's key list, and refuses only the doomed key.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let mut fixtures = Vec::new();
    let mut siblings = Vec::new();
    for _ in 0..32 {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        siblings.push(scene.adapter.attest_key(&admitted).expect("key attests"));
        fixtures.push(fixture);
    }
    let sibling = siblings[0].key;
    assert_ne!(sibling, proof.key, "precondition: a distinct sibling key");
    assert_eq!(
        scene.adapter.domains.image_keys[&(COOKIE, EXEC)].len(),
        33,
        "precondition: one wide image"
    );
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    assert_eq!(
        scene.ingest(&begin_bytes(2, 1, create, 0)),
        JournalDisposition::BeginAdmitted
    );
    let sibling_native = {
        let (native, entry) = scene
            .adapter
            .staged.open
            .iter()
            .find(|(_, entry)| entry.abandon.is_none())
            .expect("the sibling's staged call");
        let staged = entry.begin;
        let claim = keepup_claim_for_begin(&staged, staged.session_word());
        let native = *native;
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity_of_begin(&staged))
            .or_default()
            .entry(sibling)
            .or_default()
            .push_back(claim);
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(sibling);
        native
    };
    let doomed_ordinal = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.abandon.is_some())
        .expect("the doomed original")
        .begin_ordinal;
    let sibling_ordinal = scene.adapter.staged.open[&sibling_native].begin_ordinal;
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(sibling_ordinal)
            .is_some(),
        "precondition: the sibling's original holds H8 custody"
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment dooms its key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let mut polls = 0usize;
    loop {
        let mut budget = SCOPED_RECOVERY_SLICE;
        if scene
            .adapter
            .drive_rejections(&mut scene.model, &mut budget)
        {
            break;
        }
        polls += 1;
        assert!(polls < 1_000, "the doom completes");
    }
    assert!(
        scene.adapter.domains.keys[&proof.key].refused,
        "the doomed key is refused"
    );
    assert!(
        !scene.adapter.domains.keys[&sibling].refused,
        "the sibling keeps sealing"
    );
    assert!(
        scene.adapter.staged.open.contains_key(&sibling_native),
        "the sibling's exact original stays staged"
    );
    assert_eq!(
        scene.adapter.staged.open.len(),
        1,
        "only the doomed key's own original drops"
    );
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(sibling_ordinal)
            .is_some(),
        "the sibling keeps its H8 custody"
    );
    assert!(
        scene
            .adapter
            .ledger
            .h8_open_bytes_for_test(doomed_ordinal)
            .is_none(),
        "the doomed original refunds its custody"
    );
}

#[test]
fn seal_time_doom_keeps_a_sibling_exact_refused_begin_on_a_wide_image() {
    // The refused-begin twin: the sibling's exact call was refused for
    // capacity. The doom keeps it (and its census) and drops only the
    // doomed key's own history, however wide the image's key list.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            ..JournalLimits::policy()
        },
    );
    let proof = scene.attest();
    let mut fixtures = Vec::new();
    let mut sibling = None;
    for _ in 0..32 {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        let key = scene
            .adapter
            .attest_key(&admitted)
            .expect("key attests")
            .key;
        sibling.get_or_insert(key);
        fixtures.push(fixture);
    }
    let sibling = sibling.expect("a sibling key");
    assert_eq!(scene.adapter.domains.image_keys[&(COOKIE, EXEC)].len(), 33);
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    assert_eq!(
        scene.ingest(&begin_bytes(2, 1, create, 0)),
        JournalDisposition::BeginRefusedCapacity
    );
    {
        let refused = *scene
            .adapter
            .staged.refused
            .first()
            .expect("the sibling's refused call");
        let claim = AdmittedJournalClaim {
            admission: 0,
            return_ns: 0,
            // Posed directly (bypasses the filing stamp); the test
            // never sweeps, so the epoch is inert.
            filed_pass: 0,
            returned: CallFingerprint {
                image: refused.image,
                function: refused.function,
                pid_tgid: refused.pid_tgid,
                entry_ns: refused.entry_ns,
                slot: refused.slot,
                session: refused.session,
                mechanism: refused.mechanism,
                capture: refused.capture,
                slot_id: refused.slot_id,
                flags: refused.flags,
                user_type: refused.user_type,
            },
            rv: 0,
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(refused.identity())
            .or_default()
            .entry(sibling)
            .or_default()
            .push_back(claim);
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(sibling);
    }
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment dooms its key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    let mut polls = 0usize;
    loop {
        let mut budget = SCOPED_RECOVERY_SLICE;
        if scene
            .adapter
            .drive_rejections(&mut scene.model, &mut budget)
        {
            break;
        }
        polls += 1;
        assert!(polls < 1_000, "the doom completes");
    }
    assert!(
        scene.adapter.domains.keys[&proof.key].refused,
        "the doomed key is refused"
    );
    assert!(
        !scene.adapter.domains.keys[&sibling].refused,
        "the sibling keeps sealing"
    );
    assert_eq!(
        scene.adapter.staged.refused.len(),
        1,
        "the sibling's exact refused begin stays staged"
    );
    assert!(scene.adapter.staged.open.is_empty(), "the doomed original drops");
}

#[test]
fn seal_mixed_neutral_and_mutating_abandonment_still_dooms() {
    // Fix5 guard: one mutating abandonment dominates any number
    // of neutral ones — the partition dooms the key (fail
    // closed) instead of disposing around the mutating call.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof_sign = scene.attest_function("C_Sign");
    let proof_create = scene.attest();
    assert_eq!(
        proof_sign.key, proof_create.key,
        "precondition: one key holds both calls"
    );
    let sign = function_id("C_Sign");
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, sign, 0));
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    ));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&abandon_bytes(
        1,
        2,
        JOURNAL_REASON_EXEC_EXIT,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof_sign, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("the mutating abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof_sign.key)
            .expect("sealed key")
            .refused,
        "the mixed abandonment keeps its permanent refusal"
    );
}

#[test]
fn void_with_staged_sign_abandonment_preserves_key_and_rebirths() {
    // Fix5 preserve twin: a void wiping a staged neutral
    // abandonment preserves no doom and taints no image — the
    // fence suffices for effect-free calls, so the key rebirths
    // above the fence and later signs bind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_Sign");
    let sign = function_id("C_Sign");
    let outer = begin_bytes(1, 1, sign, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "the void preserves no doom for a neutral abandonment"
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the void taints no image for a neutral abandonment"
    );
    // The key rebirths above the fence and a later sign binds.
    let fence = scene.adapter.stream.consumed_through;
    let reproof = scene.attest_function("C_Sign");
    assert_eq!(reproof, proof);
    scene.ingest(&begin_bytes(1, 2, sign, 0));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("post-void rebirth binds the later sign");
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("rebound key")
            .refused,
        "the rebirth keeps the key live"
    );
}

#[test]
fn object_journal_void_fenced_sibling_binds_and_tracks() {
    // Joint re-entry (sibling incarnation): a fault void fences a
    // live registered key without dooming it. A fresh instance for
    // the same image (a re-offered birth after a take failure, or a
    // stall re-observation) names a new key. The old sibling's
    // converted history sits entirely below the void fence, so the
    // new sibling binds past it, births at the fence, and tracks
    // new sessions; the old key's below-fence receipt keeps
    // refusing.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("voided key")
            .refused,
        "a neutral void dooms nothing"
    );
    let fence = scene.adapter.stream.consumed_through;
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    // The sibling's admission pairs the staged entry's physical
    // words (production admissions carry the observed invocation's
    // own words; the scene pairs them like `prepare_claims` does
    // for the first fixture).
    let mut other = AttestationFixture::new(image_default());
    let staged = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.begin_ordinal > fence)
        .expect("post-void staged entry");
    let staged_cut = staged.begin_ordinal;
    let staged_event = staged.end.expect("staged END").end.payload_base().event;
    let admitted = other.admit_original_event("C_CreateObject", staged_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_ne!(sibling.key, proof.key, "the fresh instance names a new key");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the sibling tracks new sessions past the void");
    assert_eq!(
        success.prefix.settled().len(),
        1,
        "the post-void creation settles on the sibling"
    );
    assert_eq!(
        success.prefix.domain(),
        sibling.domain(),
        "the sibling seals its own domain"
    );
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the below-fence receipt keeps refusing");
    assert_eq!(stale.gap, JournalGap::BootstrapMismatch);
}
