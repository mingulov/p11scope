
#[test]
fn object_journal_quarantine_end_storm_stays_bounded() {
    // Repeated void + permanent-taint + establishing cycles mint
    // exactly one incarnation each, keep exactly one live, and
    // track after every cycle.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let mut prev = proof;
    for round in 0..5 {
        let epoch = 7 + round as u64;
        let thread = 10 + round as u64;
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            epoch,
            epoch + 1,
            None,
            0,
            H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
            scene.closure_generation(),
        );
        scene
            .seal_explicit(
                &faulted,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("storm void voids");
        let fence = scene.adapter.stream.consumed_through;
        let ghost = begin_bytes(thread + 20, 1, create, 0);
        assert_eq!(
            scene.ingest(&end_bytes(&ghost, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90)),
            JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
            "round {round} taints permanently"
        );
        let staged = begin_bytes(thread, 1, create, 0);
        assert_eq!(
            scene.ingest(&staged),
            JournalDisposition::BeginAdmitted,
            "round {round} stages its proof"
        );
        scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        let (staged_cut, staged_event) = {
            let staged = scene
                .adapter
                .staged.open
                .values()
                .find(|entry| entry.begin_ordinal > fence)
                .expect("post-void staged entry");
            (
                staged.begin_ordinal,
                staged.end.expect("staged END").end.payload_base().event,
            )
        };
        let admitted = scene
            .fixture
            .admit_original_event("C_CreateObject", staged_event);
        let minted = scene
            .adapter
            .attest_key(&admitted)
            .expect("round mints on new proof");
        assert_ne!(
            minted.key, prev.key,
            "round {round} mints a fresh incarnation"
        );
        prev = minted;
        scene
            .paired_admissions
            .insert(staged_cut, admitted.h0_ordinal());
        let grant = SessionBirthGrant::scripted(
            minted,
            BirthKind::AbsenceAppearance,
            fence,
            scene.closure_generation(),
        );
        let rebirth =
            BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
        scene
            .seal_at(&rebirth, epoch + 1)
            .expect("the round tracks after its mint");
    }
    assert_eq!(
        scene.adapter.domains.keys.len(),
        6,
        "one incarnation per void, never more"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        5,
        "every round ended its quarantine on new proof"
    );
}

#[test]
fn object_journal_quarantine_end_mint_needs_only_global_fence() {
    // Global fence: a post-void mint stays unfenced (newborns
    // inherit nothing — the death rule keeps its per-void-era
    // brake), yet its capable doom before the next void still
    // mints on new proof, scoped on the global fence. K0
    // exit-doomed by a void mints K1; K1 tracks, then dooms
    // capably at seal time with no further void; new proof
    // mints K2 on the global fence.
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SCOPE_LOST,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 2, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let frontier = scene.adapter.consumed_frontier();
    let faulted = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    // K1 mints on the exit doom and tracks.
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let (staged_cut, staged_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("an exit doom mints");
    assert_ne!(reborn.key, proof.key, "K1 mints past the exit doom");
    assert_eq!(
        scene.adapter.domains.keys[&reborn.key].void_fence, 0,
        "newborn keys start unfenced"
    );
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&rebirth, 8).expect("K1 tracks past the void");
    // K1 dooms capably at seal time, with no further void.
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let outer = begin_bytes(1, 4, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 4, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof mints K2 on the inherited fence.
    let third = begin_bytes(1, 5, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = scene
        .adapter
        .staged.open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let reborn2 = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a fenced capable doom");
    assert_ne!(reborn2.key, reborn.key, "K2 mints past K1's doom");
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn2,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth2 = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth2, 8)
        .expect("K2 tracks past the doom");
}

#[test]
fn object_journal_quarantine_end_sibling_needs_only_global_fence() {
    // An F1-born sibling stays unfenced, yet its own capable
    // doom before the next void still mints on new proof,
    // scoped on the global fence. K0 fenced by a void
    // authorizes S0; S0 tracks, then dooms capably at seal time
    // with no further void; new proof mints S0's next
    // incarnation.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SCOPE_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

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
    scene
        .seal_explicit(
            &faulted,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("fault audit voids");
    let fence = scene.adapter.stream.consumed_through;
    // S0 binds past the fenced key and tracks.
    let staged = begin_bytes(2, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let mut other = AttestationFixture::new(image_default());
    let (sibling_cut, sibling_event) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence)
            .expect("post-void staged sibling entry");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted = other.admit_original_event("C_CreateObject", sibling_event);
    let sibling = scene
        .adapter
        .attest_key(&admitted)
        .expect("a sibling binds past a void-fenced sibling");
    assert_eq!(
        scene.adapter.domains.keys[&sibling.key].void_fence, 0,
        "newborn keys start unfenced"
    );
    scene
        .paired_admissions
        .insert(sibling_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        sibling,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let born = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence birth attests");
    scene.seal_at(&born, 8).expect("the sibling tracks");
    // S0 dooms capably at seal time, with no further void. The
    // doom admission pairs to the staged BEGIN through S0's own
    // fixture (abandoned calls never complete, so the BEGIN's
    // derived event pairs, as prepare_claims does).
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(9, 1, getattr, 0);
    scene.ingest(&outer);
    let record =
        p11scope_ebpf_common::object_journal::decode_journal_record(&outer, &scene.descriptors)
            .expect("doom BEGIN decodes");
    let p11scope_ebpf_common::object_journal::JournalRecord::Begin(native) = record else {
        panic!("doom BEGIN input");
    };
    let doom_admitted =
        other.admit_original_event("C_GetAttributeValue", original_for_validated_begin(&native));
    scene
        .adapter
        .attest_key(&doom_admitted)
        .expect("doom groundwork attests");
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(9, 1, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene.seal_at(&born, 8).expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    // New proof for S0's binding mints its next incarnation.
    let third = begin_bytes(2, 2, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let (staged_cut, staged_event) = scene
        .adapter
        .staged.open
        .values()
        .filter(|entry| entry.begin_ordinal > fence && entry.function == create)
        .map(|entry| {
            (
                entry.begin_ordinal,
                entry.end.expect("staged END").end.payload_base().event,
            )
        })
        .max_by_key(|(cut, _)| *cut)
        .expect("newest staged creation");
    let admitted = other.admit_original_event("C_CreateObject", staged_event);
    let reborn = scene
        .adapter
        .attest_key(&admitted)
        .expect("new proof mints past a fenced capable doom");
    assert_ne!(
        reborn.key, sibling.key,
        "S0's binding mints a fresh incarnation"
    );
    // Production H0 tokens come from one global allocator; the two
    // test fixtures split the space, so advance the scene
    // watermark past the sibling's admissions for H3 coverage.
    for _ in 0..3 {
        scene.fixture.admit_function("C_Sign");
    }
    scene
        .paired_admissions
        .insert(staged_cut, admitted.h0_ordinal());
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the doom");
}

#[test]
fn seal_abandoned_getattributes_disposes_per_call_and_key_continues() {
    // Fix7: an exit-time unbounded abandonment of an effect-free
    // GetAttributes read disposes per-call with a named loss gap
    // instead of dooming the whole key: the seal succeeds, the
    // converted read stays held, the key stays live, and a later
    // read on the same key binds.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetAttributeValue", 3);
    let getattr = function_id("C_GetAttributeValue");
    scene.ingest(&begin_bytes(1, 1, getattr, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let success = scene
        .seal(&bootstrap)
        .expect("effect-free abandonment disposes per-call, key seals");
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
        "the key stays live after an effect-free abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, getattr, 0));
    scene
        .seal(&bootstrap)
        .expect("later read binds on the live key");
    assert_eq!(scene.model.project().usage.pending_calls, 2);
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "no refusal sticks for an effect-free abandonment"
    );
}

/// Randomized mixtures of effect-free read abandonments (reason,
/// conversion order, corroborated return value or none) on one key:
/// I2 -- the key is refused exactly when some abandoned call's
/// observed return carries negative authority; otherwise every
/// abandonment disposes per call with exactly one named loss gap, the
/// healthy calls stay held and no refusal sticks.
#[test]
fn seal_mixed_read_abandonments_refuse_exactly_on_negative_evidence() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
    };
    use pkcs11_types::CkRv;
    let returns = [
        None,
        Some(CkRv::OK.0),
        Some(CkRv::BUFFER_TOO_SMALL.0),
        Some(CkRv::FUNCTION_FAILED.0),
        Some(CkRv::SESSION_HANDLE_INVALID.0),
        Some(CkRv::OBJECT_HANDLE_INVALID.0),
        Some(CkRv::CRYPTOKI_NOT_INITIALIZED.0),
    ];
    let getattr = function_id("C_GetAttributeValue");
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    let (mut doomed_cases, mut disposed_cases) = (0, 0);
    for case in 0..96 {
        let calls = 1 + next(4);
        let converted = next(2) == 0;
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function_n("C_GetAttributeValue", calls as usize + 1);
        let mut begins = Vec::new();
        for sequence in 1..=calls {
            let begin = begin_bytes(1, sequence, getattr, 0);
            scene.ingest(&begin);
            begins.push(begin);
        }
        let bootstrap = scene.bootstrap(proof, 0);
        if converted {
            scene.seal(&bootstrap).expect("opens convert");
        }
        let (mut abandoned, mut negative) = (0u64, false);
        for (index, begin) in begins.iter().enumerate() {
            if next(3) == 0 {
                continue;
            }
            let sequence = index as u64 + 1;
            let returned = returns[next(returns.len() as u64) as usize];
            if let Some(rv) = returned {
                assert_eq!(
                    scene.ingest_ordinary(ordinary_for(begin, rv)),
                    JournalDisposition::ReturnObserved,
                    "case {case}"
                );
                negative |= !crate::semantics_objects::state::return_leaves_no_lifecycle_effect(
                    getattr, rv,
                );
            }
            let reason = if next(2) == 0 {
                JOURNAL_REASON_EXEC_EXIT
            } else {
                JOURNAL_REASON_ENTRY_COLLISION
            };
            let abandon = abandon_bytes(1, sequence, reason, (COOKIE, EXEC));
            assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
            abandoned += 1;
        }
        // New history so the seal is never a vacant repeat.
        scene.ingest(&begin_bytes(1, calls + 1, getattr, 0));
        let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
        let outcome = scene.seal(&bootstrap);
        let refused = scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused;
        assert_eq!(refused, negative, "case {case}: {outcome:?}");
        if negative {
            assert!(outcome.is_err(), "case {case}");
            doomed_cases += 1;
            continue;
        }
        disposed_cases += usize::from(abandoned > 0);
        outcome.unwrap_or_else(|failure| panic!("case {case}: {failure:?}"));
        assert_eq!(
            scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
            abandoned,
            "case {case}: one named loss gap per disposed call"
        );
        assert_eq!(
            scene.model.project().usage.pending_calls as u64,
            calls + 1 - abandoned,
            "case {case}: healthy calls stay held"
        );
    }
    assert!(
        doomed_cases > 0 && disposed_cases > 0,
        "both outcomes exercised"
    );
}

#[test]
fn seal_converted_getattributes_abandonment_disposes_and_key_continues() {
    // Fix7 converted twin: an unbounded abandonment staged on an
    // already-converted GetAttributes read releases its model
    // ticket per-call (no whole-key doom) while the key keeps
    // sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetAttributeValue", 3);
    let getattr = function_id("C_GetAttributeValue");
    scene.ingest(&begin_bytes(1, 1, getattr, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let success = scene
        .seal(&bootstrap)
        .expect("converted effect-free abandonment disposes per-call");
    assert_eq!(
        scene.model.project().usage.pending_calls,
        1,
        "one ticket released, one converted"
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
        !scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the key keeps sealing after a converted effect-free abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, getattr, 0));
    scene
        .seal(&bootstrap)
        .expect("later read binds on the live key");
}

#[test]
fn seal_abandoned_wrapkey_disposes_per_call() {
    // Fix7: C_WrapKey is a pure-read Access (it reads two keys and
    // emits bytes without mutating stored or operation state), so
    // its abandonment disposes per-call while the key keeps
    // sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_WrapKey", 3);
    let wrap = function_id("C_WrapKey");
    scene.ingest(&begin_bytes(1, 1, wrap, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, wrap, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    scene
        .seal(&bootstrap)
        .expect("pure-read Access abandonment disposes per-call");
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
        "the key stays live after a pure-read Access abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, wrap, 0));
    scene
        .seal(&bootstrap)
        .expect("later call binds on the live key");
}

#[test]
fn seal_abandoned_getobjectsize_disposes_per_call() {
    // Fix7: C_GetObjectSize is a pure size query (the model does
    // not even count it as a key use), so its abandonment
    // disposes per-call while the key keeps sealing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function_n("C_GetObjectSize", 3);
    let size = function_id("C_GetObjectSize");
    scene.ingest(&begin_bytes(1, 1, size, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("open converts");
    assert_eq!(scene.model.project().usage.pending_calls, 1);
    scene.ingest(&begin_bytes(1, 2, size, 0));
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    scene
        .seal(&bootstrap)
        .expect("size-query abandonment disposes per-call");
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
        "the key stays live after a size-query abandonment"
    );
    scene.ingest(&begin_bytes(1, 3, size, 0));
    scene
        .seal(&bootstrap)
        .expect("later call binds on the live key");
}

#[test]
fn seal_abandoned_signinit_still_dooms_key() {
    // Fix7 guard: C_SignInit establishes session operation state
    // (a later Sign on the same session depends on it), so its
    // abandonment is not effect-free and still dooms the whole
    // key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignInit");
    let init = function_id("C_SignInit");
    scene.ingest(&begin_bytes(1, 1, init, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-establishing abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-establishing abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_abandoned_setoperationstate_still_dooms_key() {
    // Fix7 guard: C_SetOperationState imports saved operation
    // state into the session (an OperationImport mutation), so
    // its abandonment still dooms the whole key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SetOperationState");
    let restore = function_id("C_SetOperationState");
    scene.ingest(&begin_bytes(1, 1, restore, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-import abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-import abandonment keeps its permanent refusal"
    );
}

#[test]
fn seal_abandoned_digestkey_still_dooms_key() {
    // Fix7 guard: C_DigestKey feeds its key into the session
    // digest operation (an operation-state mutation), so its
    // abandonment still dooms the whole key (fail closed).
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_DigestKey");
    let feed = function_id("C_DigestKey");
    scene.ingest(&begin_bytes(1, 1, feed, 0));
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("operation-feeding abandonment still dooms");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("sealed key")
            .refused,
        "the operation-feeding abandonment keeps its permanent refusal"
    );
}

#[test]
fn void_with_staged_getattributes_abandonment_preserves_key_and_rebirths() {
    // Fix7 preserve twin: a void wiping a staged effect-free
    // GetAttributes abandonment preserves no doom and taints no
    // image — the fence suffices for pure reads, so the key
    // rebirths above the fence and a later read binds.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 1, getattr, 0);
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
        "the void preserves no doom for an effect-free abandonment"
    );
    assert!(
        !scene.adapter.image_refused((COOKIE, EXEC)),
        "the void taints no image for an effect-free abandonment"
    );
    // The key rebirths above the fence and a later read binds.
    let fence = scene.adapter.stream.consumed_through;
    let reproof = scene.attest_function("C_GetAttributeValue");
    assert_eq!(reproof, proof);
    scene.ingest(&begin_bytes(1, 2, getattr, 0));
    let grant = SessionBirthGrant::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene
        .seal_at(&rebirth, 8)
        .expect("post-void rebirth binds the later read");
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
