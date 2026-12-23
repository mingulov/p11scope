
#[test]
fn object_journal_exec_marker_birth_requires_novel_image() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A birth BEGIN as the image's first observed record attests as
    // an exec-marker birth through the production constructor and
    // seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("novel image births");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.seal(&birth).expect("exec birth seals");

    // An image observed before its first affecting call is novel at
    // cut zero but not at cut one; the same cut one births as absence
    // and seals the later affecting call.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, scene.closure_generation()),
    )
    .expect("novel at cut zero");
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    let absence = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("observed quiet life births as absence");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let success = scene.seal(&absence).expect("absence birth seals");
    assert_eq!(success.prefix.settled().len(), 1);
    assert!(success.prefix.open_keys().is_empty());

    // An affecting ordinary before the cut breaks both kinds: the
    // image was already affecting provider state when observed.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // An unclassified ordinary function is suspect, never quiet.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let mut unknown = ordinary_for(&begin, 0);
    unknown.slot = 99;
    unknown.target_function = 104;
    scene.ingest_ordinary(unknown);
    scene.ingest(&begin);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // A birth with zero observed history proves nothing: attestation
    // refuses, and the seal maps it to a bootstrap mismatch.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ImageUnknown)
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("unknown image never seals");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
}

/// DEMO-4 late attach: an image already affecting provider
/// state before the cut (the already-running browser) can never
/// birth as exec or absence, but births as attach-observed at
/// the cut and seals calls that start after it. The birth
/// claims nothing about pre-cut history. A tainted or
/// never-sighted image still refuses, and an audit failure
/// after the cut breaks the attach chain.
#[test]
fn object_journal_attach_birth_for_preexisting_image() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    // Exec and absence keep refusing this history (pinned above);
    // attach-observed attests at the same cut.
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    assert_eq!(birth.birth(), BirthKind::AttachObserved);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let success = scene.seal(&birth).expect("attach birth seals");
    assert_eq!(success.prefix.settled().len(), 1);

    // Zero observed history still proves nothing.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AttachObserved,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::ImageUnknown)
    );
}

/// v0.7.0 issue 1 (verify level): an attach-observed birth over a
/// DIRTY marker word attests and seals. DIRTY proves a lost
/// prefix (a watched call was refused or lost before the cut),
/// which attach-observed accounts as not-attributed; it never
/// authorizes exec or absence. The seal re-checks the same fresh
/// word through the same rule, so the birth keeps sealing.
#[test]
fn object_journal_attach_birth_accepts_dirty_marker_word() {
    use p11scope_ebpf_common::journal_marker::MARKER_DIRTY;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let begin = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&begin, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    scene.ingest_ordinary(affecting);
    scene.ingest(&begin);
    let image = (proof.key.cookie, proof.key.exec);
    let evidence = SessionBirthEvidence::scripted_with_marker_word(
        image,
        BirthKind::AttachObserved,
        scene.closure_generation(),
        MARKER_DIRTY,
    );
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted_with_evidence(
            proof,
            BirthKind::AttachObserved,
            1,
            scene.closure_generation(),
            evidence,
        ),
    )
    .expect("attach-observed attests over a DIRTY marker");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_with_marker_word(
        image,
        BirthKind::AttachObserved,
        scene.closure_generation(),
        MARKER_DIRTY,
    );
    let success = scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("the seal re-check accepts the DIRTY word");
    assert_eq!(success.prefix.settled().len(), 1);
}

#[test]
fn object_journal_absence_birth_requires_clean_chain() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An audit failure between first sighting and birth breaks the
    // clean chain the witness requires, even though the failure kept
    // staged inputs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let mut seen = ordinary_for(&begin, 0);
    seen.slot = 99;
    scene.ingest_algorithm_quiet(seen);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let pending = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through - 1),
        scene.closure_generation(),
        scene.adapter.stream.consumed_through + 1,
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &pending,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("undisposed H3 refuses");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );

    // A forked child observed only through an inherited terminal can
    // never birth: the orphan END taints the child image while the
    // parent stays useful.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let parent = begin_bytes(1, 1, create, 0);
    scene.ingest(&parent);
    let child_begin = begin_bytes_image(9, 1, create, 0, (COOKIE + 7, EXEC));
    let orphan = end_bytes(&child_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&orphan),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin)
    );
    let child_image = ImageIdentity {
        task_cookie: COOKIE + 7,
        exec_id: EXEC,
    };
    let mut child_fixture = AttestationFixture::new(child_image);
    assert_eq!(
        scene.adapter.attest_key(&child_fixture.admit()),
        Err(AttestationRefusal::ImageTainted)
    );
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("parent seals despite the fork");

    // A fork record sighting the child marks inheritance as
    // affecting: the child can neither exec-birth above the fork nor
    // claim absence, while the parent's own quiet sighting births.
    let mut scene = Scene::new(image_default());
    let parent_proof = scene.attest();
    let child_image = ImageIdentity {
        task_cookie: COOKIE + 9,
        exec_id: EXEC,
    };
    let mut child_fixture = AttestationFixture::new(child_image);
    let child_proof = scene
        .adapter
        .attest_key(&child_fixture.admit())
        .expect("child key attests");
    let begin = begin_bytes(1, 1, create, 0);
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.child_image = child_image;
    scene.ingest_algorithm_quiet(fork);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::ExecMarker,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken)
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven)
    );
    scene.ingest(&begin);
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            parent_proof,
            BirthKind::AbsenceAppearance,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("parent quiet life births");
}

#[test]
fn object_journal_fork_sighting_preserves_exec_novelty() {
    // A TRUE fork record (event_type FORK) sights the child as
    // inheritance: first_seen/first_affecting date it, but no
    // provider history exists, so the child exec-births above the
    // fork however the fork ring drains against the call journal.
    // A pre-cut CALL still breaks novelty. Mutation: read
    // first_seen in the ExecMarker check (or date history for fork
    // records) and the first attest below refuses NoveltyBroken.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let child_image = ImageIdentity {
        task_cookie: COOKIE + 11,
        exec_id: EXEC,
    };
    let mut child_fixture = AttestationFixture::new(child_image);
    let child_proof = scene
        .adapter
        .attest_key(&child_fixture.admit())
        .expect("child key attests");
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.child_image = child_image;
    scene.ingest_ordinary(fork);
    let sighting = scene
        .adapter
        .domains.sightings
        .get(&(COOKIE + 11, EXEC))
        .expect("fork sights the child");
    assert_eq!(sighting.first_seen, 1);
    assert_eq!(sighting.first_affecting, Some(1));
    assert_eq!(
        sighting.first_history, None,
        "a fork carries no provider history"
    );
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            child_proof,
            BirthKind::ExecMarker,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("fork-sighted exec is novel at its cut");
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::AbsenceAppearance,
                1,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::AbsenceUnproven),
        "fork inheritance still affects absence births"
    );
    // The child's first call dates history: the same cut above the
    // fork still births, but a cut at/after the call refuses.
    scene.ingest(&begin_bytes_image(1, 1, create, 0, (COOKIE + 11, EXEC)));
    let sighting = scene
        .adapter
        .domains.sightings
        .get(&(COOKIE + 11, EXEC))
        .expect("call keeps the sighting");
    assert_eq!(sighting.first_history, Some(2));
    BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            child_proof,
            BirthKind::ExecMarker,
            1,
            scene.closure_generation(),
        ),
    )
    .expect("cut above the fork still births after the call");
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                child_proof,
                BirthKind::ExecMarker,
                2,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken),
        "a pre-cut call still breaks novelty"
    );
}

#[test]
fn object_journal_exec_marker_cut_backdates_to_cookie_mint() {
    // Scan-delayed exec detection (nesting-66 cell): the fork mints
    // the cookie at 1, the exec's first call under the post-exec
    // image consumes at 2, and the birth is attempted a quantum late
    // with cut=10. The same-image call postdates the exec in time,
    // so the exec is novel: the cut backdates to the cookie mint,
    // and the receipt carries the effective cut for the seal.
    // (Exec ids are opaque labels here: the fixture routes exec 0,
    // so the post-exec image takes EXEC and the pre-exec mint a
    // distinct id. The mechanism keys on cookie plus sighting
    // order, never on exec sequence.) Mutation: keep the quantum
    // cut and the attest below refuses NoveltyBroken.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let cookie = COOKIE + 21;
    let pre = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC + 9,
    };
    let post = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC,
    };
    let mut fixture = AttestationFixture::new(post);
    let proof = scene
        .adapter
        .attest_key(&fixture.admit())
        .expect("post-exec key attests");
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.child_image = pre;
    scene.ingest_ordinary(fork);
    scene.ingest(&begin_bytes_image(1, 1, create, 0, (cookie, EXEC)));
    let sighting = scene
        .adapter
        .domains.sightings
        .get(&(cookie, EXEC))
        .expect("call sights the post-exec image");
    assert_eq!(sighting.first_history, Some(2));
    let receipt = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 10, scene.closure_generation()),
    )
    .expect("late-cut exec with post-mint calls is novel");
    assert_eq!(
        receipt.birth_cut(),
        1,
        "the receipt carries the backdated cut"
    );
}
