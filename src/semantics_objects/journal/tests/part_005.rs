
#[test]
fn object_journal_start_terminal_matrix() {
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};

    // Healthy creation through real admission, decode, ingest and seal.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("healthy seal passes");
        assert_eq!(success.prefix.settled().len(), 1);
        assert!(success.prefix.open_keys().is_empty());
        assert!(has_effect(&success.effects, "created"));
        assert_eq!(scene.model.project().objects.len(), 1);
    }

    // Creation then destruction of the minted handle settles both.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        scene.attest_function("C_DestroyObject");
        let create = function_id("C_CreateObject");
        let destroy = function_id("C_DestroyObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let mut kill = begin_bytes(1, 2, destroy, 0);
        put_u64(&mut kill, 88, 0x9090_9090_9090_9090);
        kill[126] = 1;
        scene.ingest(&kill);
        scene.ingest(&end_bytes(&kill, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 60));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("create+destroy seal passes");
        assert!(has_effect(&success.effects, "created"));
        assert!(has_effect(&success.effects, "destroyed"));
        let objects = &scene.model.project().objects;
        assert_eq!(objects.len(), 1);
        assert_eq!(
            objects[0].lifetime,
            crate::semantics_objects::Lifetime::Destroyed
        );
    }

    // A neutral call seals through the absent-tail path with no
    // object effect: ordering only.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_Sign");
        let sign = function_id("C_Sign");
        let begin = begin_bytes(1, 1, sign, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50)),
            JournalDisposition::EndStaged
        );
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("neutral seal passes");
        assert_eq!(success.prefix.settled().len(), 1);
        assert!(success.prefix.open_keys().is_empty());
        assert!(!has_effect(&success.effects, "created"));
        assert!(!has_effect(&success.effects, "referenced"));
        assert!(!has_effect(&success.effects, "destroyed"));
        assert!(scene.model.project().objects.is_empty());
    }

    // Failed and pending terminals settle without creating objects.
    for rv in [RV_FAILED, rv_pending()] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, rv, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("error seal passes");
        assert!(!has_effect(&success.effects, "created"));
        assert!(scene.model.project().objects.is_empty());
    }

    // Terminal before BEGIN invalidates; re-ingest never double-admits.
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
        );
        // The image is tainted: attestation refuses and ingest refuses.
        let admitted = scene.fixture.admit();
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ImageTainted)
        );
        assert_eq!(scene.ingest(&begin), JournalDisposition::Refused);
    }

    // Duplicate BEGIN, duplicate END and NO_END completion contradict.
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin)
        );
    }
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal)
        );
    }
    {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, JOURNAL_BEGIN_NO_END);
        scene.ingest(&begin);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::NoEndCompleted)
        );
    }

    // Sequence regression contradicts, including across a sealed
    // frontier: floors never reset.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let first = begin_bytes(1, 5, create, 0);
        scene.ingest(&first);
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("first seal passes");
        let regressed = begin_bytes(1, 3, create, 0);
        assert_eq!(
            scene.ingest(&regressed),
            JournalDisposition::Contradiction(JournalContradiction::SequenceRegression)
        );
    }
}

#[test]
fn object_journal_abandon_unbounded_invalidates_scope() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_IDENTITY_REFUSED,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A nested same-slot call abandons the outer START; the outer
    // provider frame resumes and another thread uses a colliding
    // handle. No terminal, rescan or rebootstrap recovers the
    // incarnation's object proof.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    let inner = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&outer), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&inner), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("unbounded abandon refuses the seal");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    // The refusal reports its invalidation; nothing is swallowed.
    assert!(has_effect(&failure.effects, "gap"));
    assert!(scene.model.project().objects.is_empty());

    // No rebootstrap while the image is still clean: a fresh birth
    // cut still meets the refused key.
    let readmitted = scene.fixture.admit();
    let reproof = scene.adapter.attest_key(&readmitted).expect("key rebinds");
    let rebootstrap = scene.bootstrap(reproof, scene.adapter.stream.consumed_through);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let retry = scene
        .seal_explicit(
            &audit,
            &rebootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&rebootstrap),
        )
        .expect_err("refused key never reseals");
    assert_eq!(retry.gap, JournalGap::DomainTainted);
    // The outer provider frame resumes with a late END: terminal
    // before BEGIN on disposed custody, never a completion.
    let late = end_bytes(&outer, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    assert_eq!(
        scene.ingest(&late),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    // The image is now tainted too: re-attestation refuses, and another
    // thread's colliding handle use meets refused custody.
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
    let colliding = begin_bytes(2, 1, create, 0);
    assert_eq!(scene.ingest(&colliding), JournalDisposition::Refused);
    assert!(scene.model.project().objects.is_empty());
    assert!(scene.model.project().gap(super::ObjectGap::Loss) >= 1);

    // Every other unbounded reason refuses identically.
    for reason in [
        JOURNAL_REASON_ENTRY_COLLISION,
        2,
        3,
        4,
        JOURNAL_REASON_IDENTITY_REFUSED,
        JOURNAL_REASON_EXEC_EXIT,
        7,
        8,
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&abandon_bytes(1, 1, reason, (COOKIE, EXEC)));
        let bootstrap = scene.bootstrap(proof, 0);
        let failure = scene
            .seal(&bootstrap)
            .expect_err("unbounded reason refuses the seal");
        assert_eq!(failure.gap, JournalGap::DomainTainted, "reason {reason}");
        assert!(scene.model.project().objects.is_empty());
    }

    // Stop with a held call invalidates and refuses; the provider's
    // late terminal meets a stopped adapter, never a rebootstrap.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let held = begin_bytes(1, 1, create, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("open call seals listed");
    assert_eq!(success.prefix.open_keys().len(), 1);
    let stopped = scene.adapter.stop(&mut scene.model);
    assert!(has_effect(&stopped, "gap") || scene.model.project().gap(super::ObjectGap::Loss) >= 1);
    let late = end_bytes(&held, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    assert_eq!(scene.ingest(&late), JournalDisposition::Refused);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let retry = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stopped adapter never seals");
    assert_eq!(retry.gap, JournalGap::Stopped);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );
    assert!(scene.model.project().objects.is_empty());

    // An unrelated proved scope stays useful on the same adapter.
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    let proof_b = scene
        .adapter
        .attest_key(&other.admit())
        .expect("second key attests");
    let doomed = begin_bytes(1, 1, create, 0);
    scene.ingest(&doomed);
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_ENTRY_COLLISION,
        (COOKIE, EXEC),
    ));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    assert_eq!(
        scene.seal(&bootstrap_a).expect_err("A refuses").gap,
        JournalGap::DomainTainted
    );
    let healthy = begin_bytes_image(2, 1, create, 0, (COOKIE + 1, EXEC));
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50),
    );
    assert_eq!(scene.ingest(&healthy), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap_b = scene.bootstrap(proof_b, 1);
    let success = scene.seal(&bootstrap_b).expect("B seals");
    assert!(has_effect(&success.effects, "created"));

    // Unknown scope (fault change) voids every staged scope at once
    // and fences the loss explicitly; resumption names the fence and
    // proves new history above it, never below it and never vacuous.
    let audit = JournalAuditReceipt::scripted(
        7,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap_b,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap_b),
        )
        .expect_err("fault change refuses");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    // The void is explicit: proved views retire and the loss counter
    // records the fenced interval.
    assert!(has_effect(&failure.effects, "retired"));
    assert!(scene.model.project().gap(super::ObjectGap::OutcomeLost) >= 1);
    let reproof = scene
        .adapter
        .attest_key(&other.admit())
        .expect("B re-attests");
    let fence = scene.adapter.stream.consumed_through;
    assert_eq!(fence, 4);
    // Below the fence refuses; at the fence with no new history waits.
    for (cut, gap) in [
        (fence - 1, JournalGap::BootstrapMismatch),
        (fence, JournalGap::BoundNotReady),
    ] {
        let rebootstrap = BootstrapReceipt::scripted(
            reproof,
            BirthKind::AbsenceAppearance,
            cut,
            scene.closure_generation(),
        );
        // The void advanced the cumulative baseline to 8: the
        // resumption seals under the fresh epoch.
        let outcome = scene.seal_at(&rebootstrap, 8);
        assert_eq!(outcome.expect_err("fence gates resumption").gap, gap);
    }
    // New history above the fence seals under the fresh birth.
    let create = function_id("C_CreateObject");
    let healthy = begin_bytes_image(3, 1, create, 0, (COOKIE + 1, EXEC));
    scene.admit_other_end(
        &mut other,
        "C_CreateObject",
        &end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70),
    );
    scene.ingest(&healthy);
    scene.ingest(&end_bytes(&healthy, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let rebootstrap = BootstrapReceipt::scripted(
        reproof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let success = scene
        .seal_at(&rebootstrap, 8)
        .expect("fresh attestation resumes above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert!(has_effect(&success.effects, "created"));
}

#[test]
fn object_journal_abandon_bounded_lost_outcome() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Observed synchronous return at 5, ABANDON-9 at 7: the bound is
    // the return cut, never the disposal ordinal. An earlier seal
    // covers through 2; the derived fence lands strictly above the
    // pending bound at 6, which the model accepts.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(3);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal covers through 2");
    let begin = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    scene.ingest_ordinary(pad);
    assert_eq!(
        scene.ingest(&abandon_bytes(
            1,
            2,
            JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged
    );
    assert_eq!(scene.adapter.stream.consumed_through, 7);
    // The birth stays below staged history; the seal derives the
    // model's fence strictly above the pending return cut. The bound
    // is the return cut 5, never the disposal ordinal 7: a mutant
    // deriving from disposal would fence 8, and a mutant skipping
    // the pending bound would fence 3 and leave the model refusing
    // its floor.
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("bounded loss seals");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(6));
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::BootstrapRefused
            }
        )),
        "derived fence clears the model floor"
    );
    assert!(success.prefix.settled()[0].abandoned);
    // The lost call creates no object result and no reference.
    assert!(!has_effect(&success.effects, "created"));
    assert!(!has_effect(&success.effects, "referenced"));
    assert!(!has_effect(&success.effects, "first-observed"));
    // A later seal keeps valid history flowing under the same pinned
    // birth: the next healthy creation settles, fenced above both
    // the recorded bound and the last sealed frontier.
    let healthy = begin_bytes(1, 3, create, 0);
    scene.ingest(&healthy);
    scene.ingest(&end_bytes(
        &healthy,
        OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 120,
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("later seal passes");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(8));
    assert!(has_effect(&success.effects, "created"));

    // Without corroboration the bound is not ready: the seal waits
    // with staged inputs kept, and a pending return never corroborates.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, rv_pending())),
        JournalDisposition::OrdinaryCounted
    );
    scene.ingest(&abandon_bytes(
        1,
        1,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
        (COOKIE, EXEC),
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("uncorroborated bound waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    // The corroborating return in the other arrival order completes it.
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("late corroboration seals");
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), Some(5));
}

#[test]
fn object_journal_continuity_precedes_result_reads() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Every repeated entry fact must agree exactly, or the END is a
    // contradiction: no completion is staged and no result is read.
    type Mutate = Box<dyn Fn(&mut [u8; 632])>;
    let mutations: Vec<(&str, Mutate)> = vec![
        ("image-cookie", Box::new(|end| end[24 + 288] ^= 0xFF)),
        ("image-exec", Box::new(|end| end[24 + 296] ^= 0xFF)),
        ("pid", Box::new(|end| end[24 + 16] ^= 0xFF)),
        ("session", Box::new(|end| end[24 + 32] ^= 0xFF)),
        ("slot", Box::new(|end| end[24 + 104] ^= 0xFF)),
        ("mechanism", Box::new(|end| end[24 + 48] ^= 0xFF)),
        ("capture", Box::new(|end| end[24 + 280] ^= 0x01)),
        ("slot-id", Box::new(|end| end[24 + 40] ^= 0xFF)),
        ("flags", Box::new(|end| end[24 + 56] ^= 0xFF)),
        ("user-type", Box::new(|end| end[24 + 112] ^= 0xFF)),
        ("entry-ip", Box::new(|end| end[24 + 328] ^= 0xFF)),
        ("entry-stamp", Box::new(|end| end[24 + 336] ^= 0xFF)),
        (
            "requested",
            Box::new(|end| {
                end[24 + 368 + 128] = 1;
                end[24 + 368 + 160] = 1;
                end[24 + 368 + 161] = 1;
            }),
        ),
        (
            "return-before-entry",
            Box::new(|end| {
                end[24..32].copy_from_slice(&(ENTRY_NS - 1).to_le_bytes());
                end[32..40].copy_from_slice(&0u64.to_le_bytes());
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut scene = Scene::new(image_default());
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        mutate(&mut end);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "{name} mismatch contradicts"
        );
    }

    // Input words and statuses disagree on a Destroy: both sides
    // decode (finite VALUE/UNREADABLE positions) but never complete.
    {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
        let mut scene = Scene::new(image_default());
        let destroy = function_id("C_DestroyObject");
        let mut begin = begin_bytes(1, 1, destroy, 0);
        put_u64(&mut begin, 88, 0x1111_1111_1111_1111);
        begin[126] = 1;
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
        end[24 + 368 + 16] ^= 0xFF;
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "input word mismatch contradicts"
        );
    }
    {
        use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
        let mut scene = Scene::new(image_default());
        let destroy = function_id("C_DestroyObject");
        let mut begin = begin_bytes(1, 1, destroy, 0);
        put_u64(&mut begin, 88, 0x1111_1111_1111_1111);
        begin[126] = 1;
        scene.ingest(&begin);
        let mut end = end_bytes(&begin, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50);
        end[24 + 368 + 112] = 3;
        end[24 + 368 + 16..24 + 368 + 24].fill(0);
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch),
            "input status mismatch contradicts"
        );
    }

    // A valid END for another descriptor decodes but never completes
    // this BEGIN: descriptor agreement is exact.
    {
        let mut scene = Scene::new(image_default());
        let sign = function_id("C_Sign");
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, sign, 0);
        scene.ingest(&begin);
        let foreign = begin_bytes(1, 1, create, 0);
        let end = end_bytes(&foreign, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        // Same constants, so only the descriptor disagrees.
        assert_eq!(
            scene.ingest(&end),
            JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch)
        );
    }

    // The exact positive twin stages and settles.
    {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let success = scene.seal(&bootstrap).expect("exact agreement seals");
        assert!(has_effect(&success.effects, "created"));
    }
}

#[test]
fn object_journal_busy_before_end() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A live-path BUSY stall ends the quantum with the cursor held:
    // the frontier covers exactly the consumed prefix, and the rest
    // flows on the next collection.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.bind_session_drain();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    scene.prepare_record_claims(&[begin.to_vec(), end.to_vec()]);
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.busy_after = Some(1);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let first = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!((first.ingested, first.ordinary), (1, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene
        .seal_collected(&bootstrap, &first)
        .expect("prefix frontier seals");
    assert_eq!(held.prefix.open_keys().len(), 1);
    let second = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!((second.ingested, second.ordinary), (1, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal_collected(&bootstrap, &second)
        .expect("completed frontier seals");
    assert!(has_effect(&success.effects, "created"));

    // A stall before the first record consumes nothing at all.
    // (Bound, so the zero-consumption proves the BUSY stall, not an
    // unbound-drain refusal.)
    let mut scene = Scene::new(image_default());
    scene.attest();
    scene.bind_session_drain();
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.busy_after = Some(0);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let first = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((first.ingested, first.ordinary), (0, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 0);

    // The bounded path: Pending at the stop holds the frontier with
    // nothing consumed; Pending below the stop is the ungated-writer
    // error, also consuming nothing.
    let mut scene = Scene::new(image_default());
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.pending_before = 1;
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let outcome = scene
        .drain_bounded_to(&mut drain, 0)
        .expect("pending at the stop is legal");
    assert_eq!(outcome, (false, false));
    assert_eq!(scene.adapter.stream.consumed_through, 0);
    let outcome = scene
        .drain_bounded_to(&mut drain, 16)
        .expect("bounded drain consumes to the stop");
    assert_eq!(outcome, (false, false));
    assert_eq!(scene.adapter.stream.consumed_through, 2);

    let mut scene = Scene::new(image_default());
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.pending_before = 1;
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let outcome = scene.drain_bounded_to(&mut drain, 8);
    assert!(outcome.is_err(), "busy below the stop errors");
    assert_eq!(scene.adapter.stream.consumed_through, 0);
}

#[test]
fn object_journal_frontier_requires_complete_disposition() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A delayed seal proves exactly what prompt sealing proves.
    let build = |delayed: bool| {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_calls(2);
        let create = function_id("C_CreateObject");
        let first = begin_bytes(1, 1, create, 0);
        scene.ingest(&first);
        scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
        let held = scene.adapter.consumed_frontier();
        let second = begin_bytes(1, 2, create, 0);
        scene.ingest(&second);
        scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        let bootstrap = scene.bootstrap(proof, 0);
        if !delayed {
            let frontier = held;
            let audit = scene.audit();
            scene
                .seal_explicit(
                    &audit,
                    &bootstrap,
                    frontier,
                    SessionBirthEvidence::scripted_for_receipt(&bootstrap),
                )
                .expect("prompt first seal passes");
        }
        let frontier = scene.adapter.consumed_frontier();
        let audit = scene.audit();
        scene
            .seal_explicit(
                &audit,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect("final seal passes");
        // Proved relationships only: the prompt run's second seal
        // reuses the covered bootstrap and counts one expected
        // BootstrapRefused gap the delayed run never takes.
        let projection = scene.model.project();
        format!(
            "{:?}{:?}{:?}",
            projection.objects, projection.sessions, projection.usage
        )
    };
    assert_eq!(build(false), build(true));

    // A frontier below the sealed-through cut regresses.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let held = scene.adapter.consumed_frontier();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            held,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("regressed frontier refuses");
    assert_eq!(failure.gap, JournalGap::FrontierRegression);

    // Undisposed H3 history refuses without voiding: the same staged
    // inputs seal once disposition covers them.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let short = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(frontier.cut() - 1),
        scene.closure_generation(),
        frontier.cut() + 1,
    );
    let failure = scene
        .seal_explicit(
            &short,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("undisposed H3 refuses");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    let audit = scene.audit();
    let success = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("covered disposition seals the kept inputs");
    assert_eq!(success.prefix.settled().len(), 1);

    // A staged H3 loss voids and fences: resumption names the
    // fence and proves new history above it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        3,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    // Vacuous resumption at the fence waits for new history.
    let fence = scene.adapter.stream.consumed_through;
    assert_eq!(fence, 2);
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let waiting = scene
        .seal_explicit(
            &audit,
            &resume,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&resume),
        )
        .expect_err("empty resumption waits");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // New history above the fence seals under the fresh birth. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let again = begin_bytes(1, 2, create, 0);
    scene.ingest(&again);
    scene.ingest(&end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let success = scene
        .seal(&resume)
        .expect("resumption seals above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(has_effect(&success.effects, "created"));
}
