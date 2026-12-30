#[test]
fn object_journal_exec_marker_cut_backdate_boundaries() {
    // No backdate without a strictly-earlier fork-only sighting of
    // the same cookie; never above the quantum cut; never below
    // the key fence. Other birth kinds keep their exact cut.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    // Daemon: calls only, no fork sighting. The quantum cut stands,
    // so a late cut still breaks novelty exactly as before.
    let daemon = ImageIdentity {
        task_cookie: COOKIE + 31,
        exec_id: EXEC,
    };
    let mut daemon_fixture = AttestationFixture::new(daemon);
    let daemon_proof = scene
        .adapter
        .attest_key(&daemon_fixture.admit())
        .expect("daemon key attests");
    scene.ingest(&begin_bytes_image(1, 1, create, 0, (COOKIE + 31, EXEC)));
    assert_eq!(
        scene
            .adapter
            .exec_marker_cut(&daemon_proof, BirthKind::ExecMarker, 10, 0),
        10,
        "no mint sighting keeps the quantum cut"
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                daemon_proof,
                BirthKind::ExecMarker,
                10,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken),
        "daemon late cut still breaks novelty"
    );
    // Ring-reordered fork/call: the fork-only sighting is not
    // strictly earlier than the image's own first sighting, so no
    // backdate (fail closed on disorder).
    let cookie = COOKIE + 32;
    let post = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC,
    };
    let mut fixture = AttestationFixture::new(post);
    let proof = scene
        .adapter
        .attest_key(&fixture.admit())
        .expect("reordered key attests");
    scene.ingest(&begin_bytes_image(1, 2, create, 0, (cookie, EXEC)));
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.child_image = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC + 9,
    };
    scene.ingest_ordinary(fork);
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                10,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken),
        "call predating the mint keeps the quantum cut"
    );
    // Other birth kinds keep their exact cut.
    assert_eq!(
        scene
            .adapter
            .exec_marker_cut(&daemon_proof, BirthKind::AbsenceAppearance, 10, 0),
        10,
        "absence keeps the quantum cut"
    );
    assert_eq!(
        scene
            .adapter
            .exec_marker_cut(&daemon_proof, BirthKind::AttachObserved, 10, 0),
        10,
        "attach keeps the quantum cut"
    );
}

#[test]
fn object_journal_dropped_calls_keep_the_late_cut() {
    // Fork, calls dropped before the process bound, then a late bind: the
    // history must start above the dropped calls, not at the fork.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE + 33, EXEC);
    let mut fork = ordinary_for(&begin_bytes(1, 1, create, 0), 0);
    fork.slot = 99;
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.child_image = ImageIdentity {
        task_cookie: image.0,
        exec_id: EXEC + 9,
    };
    scene.ingest_ordinary(fork);
    scene.ingest(&begin_bytes_image(1, 1, create, 0, image));
    assert!(scene.adapter.refuse_other_caller_image(image));
    scene.adapter.untaint_shed_image(image);
    assert!(scene.adapter.shed_taint_lifted(image));
    let mut fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: image.0,
        exec_id: image.1,
    });
    let proof = scene
        .adapter
        .attest_key(&fixture.admit())
        .expect("the bound key attests");
    let grant = |birth| {
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(proof, birth, 10, scene.closure_generation()),
        )
    };
    assert_eq!(
        grant(BirthKind::ExecMarker),
        Err(BirthRefusal::NoveltyBroken),
        "the whole history is not known"
    );
    assert!(
        grant(BirthKind::AttachObserved).is_ok(),
        "the history above the dropped calls is"
    );
}

#[test]
fn object_journal_exec_marker_cut_backdate_floors_at_fence() {
    // The backdate never drops below the key fence: pre-fence
    // history keeps its NoveltyBroken (void-reseed) path instead of
    // converting to a fence refusal.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let cookie = COOKIE + 41;
    let post = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC,
    };
    let mut fixture = AttestationFixture::new(post);
    let proof = scene
        .adapter
        .attest_key(&fixture.admit())
        .expect("fenced key attests");
    let mut fork = ordinary_for(&begin, 0);
    fork.slot = 99;
    fork.event_type = p11scope_ebpf_common::event_type::FORK;
    fork.child_image = ImageIdentity {
        task_cookie: cookie,
        exec_id: EXEC + 9,
    };
    scene.ingest_ordinary(fork);
    scene.ingest(&begin_bytes_image(1, 1, create, 0, (cookie, EXEC)));
    *scene.adapter.stream.voided_through.edit() = 3;
    assert_eq!(
        scene
            .adapter
            .exec_marker_cut(&proof, BirthKind::ExecMarker, 10, 3),
        3,
        "the backdate floors at the fence"
    );
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                proof,
                BirthKind::ExecMarker,
                10,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::NoveltyBroken),
        "pre-fence history keeps its reseed path"
    );
}

#[test]
fn object_journal_birth_cut_covers_and_pins_history() {
    // Direct: the cover rule over staged begins, ignoring staged
    // history for other images and vacuous when nothing is staged.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let live = scene.adapter.live_keys_for_image(image);
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 0)
    );
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.prepare_claims();
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 0)
    );
    assert!(
        !scene
            .adapter
            .birth_covers_staged(proof.key, &live, image, 1)
    );
    assert!(
        scene
            .adapter
            .birth_covers_staged(proof.key, &live, (COOKIE + 1, EXEC), 1)
    );

    // Pinning: the birth pins per key-era at first seal. Another
    // image's record lands first, so the scene image is first
    // sighted at 2 and both cuts 0 and 1 verify as exec-novel; the
    // moved birth still refuses on the pin alone.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let anchor = begin_bytes(1, 1, create, 0);
    let mut foreign = ordinary_for(&anchor, 0);
    foreign.slot = 99;
    foreign.image = ImageIdentity {
        task_cookie: COOKIE + 3,
        exec_id: EXEC,
    };
    foreign.target_function = function_id("C_GetInfo");
    scene.ingest_ordinary(foreign);
    scene.ingest(&begin_bytes(1, 1, create, 0));
    let first = scene.bootstrap(proof, 0);
    scene.seal(&first).expect("first seal pins the birth");
    let moved = scene.bootstrap(proof, 1);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &moved,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&moved),
        )
        .expect_err("moved birth refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // A repeat at the unchanged frontier waits instead of
    // succeeding vacuously; new history resumes progress under the
    // same pinned birth.
    let repeat = scene.seal(&first).expect_err("repeat waits");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.seal(&first).expect("pinned birth re-seals");
}

#[test]
fn object_journal_closure_generation_binds_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy history seals under the observed sealing generation.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("observed-closure seal passes");
    // A later sealing advances the closure: both envelopes are
    // genuinely sealed, so the newer generation is strictly
    // greater. Advancing retires old audits and old receipts alike.
    let aux = AttestationFixture::new(image_default());
    let advanced = aux.attachment().generation();
    assert!(
        advanced > scene.closure_generation(),
        "later sealings mint strictly greater generations"
    );
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
    let frontier = scene.adapter.consumed_frontier();
    let stale_audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &stale_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale audit refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        advanced,
    );
    let refused = scene
        .seal_explicit(
            &fresh_audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stale receipt refuses");
    assert_eq!(refused.gap, JournalGap::ClosureStale);
    // Fresh production attestation under the live generation seals
    // new history.
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let birth = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(proof, BirthKind::ExecMarker, 0, advanced),
    )
    .expect("live generation attests");
    let frontier = scene.adapter.consumed_frontier();
    let fresh_audit = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        advanced,
    );
    let success = scene
        .seal_explicit(
            &fresh_audit,
            &birth,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&birth),
        )
        .expect("live generation seals");
    assert_eq!(success.prefix.settled().len(), 1);
    // Regressions refuse; repeats are idempotent; stale attestation
    // refuses at the constructor.
    assert!(
        !scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(scene.attachment()))
    );
    assert!(
        scene
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(aux.attachment()))
    );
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
        Err(BirthRefusal::ClosureStale)
    );
}

#[test]
fn object_journal_stop_provider_continues() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One creation seals, one call stays held, then stop invalidates
    // the tracked incarnation and reports it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let held = begin_bytes(1, 2, create, 0);
    scene.ingest(&held);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pre-stop seal passes");
    scene.adapter.stop(&mut scene.model);
    assert!(scene.model.project().gap(super::ObjectGap::Loss) >= 1);
    // The provider's late terminal meets a stopped adapter: refused
    // as unjournaled, never terminal proof and never a
    // contradiction. Stop Q is no terminal bound.
    let late = end_bytes(&held, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90);
    let consumed = scene.adapter.stream.consumed_through;
    assert_eq!(scene.ingest(&late), JournalDisposition::Refused);
    assert_eq!(scene.adapter.stream.consumed_through, consumed + 1);
    assert_eq!(scene.ingest(&held), JournalDisposition::Refused);
    // Seals and attestations refuse; sealed history stays.
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("stopped adapter never seals");
    assert_eq!(refused.gap, JournalGap::Stopped);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );
    assert_eq!(scene.model.project().objects.len(), 1);
    // Stop is idempotent and quiet the second time.
    let again = scene.adapter.stop(&mut scene.model);
    assert!(again.effects.is_empty());
}

#[test]
fn object_journal_image_sighting_capacity() {
    // Two sightings fit; the third image is untrackable: its record
    // is refused and the image tainted, while tracked images stay
    // useful.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 2,
        },
    );
    let create = function_id("C_CreateObject");
    let getinfo = function_id("C_GetInfo");
    let anchor = begin_bytes(1, 1, create, 0);
    let mut first = ordinary_for(&anchor, 0);
    first.slot = 99;
    first.target_function = getinfo;
    assert_eq!(
        scene.ingest_ordinary(first),
        JournalDisposition::OrdinaryCounted
    );
    let image_b = ImageIdentity {
        task_cookie: COOKIE + 11,
        exec_id: EXEC,
    };
    let mut second = ordinary_for(&anchor, 0);
    second.slot = 99;
    second.image = image_b;
    second.target_function = getinfo;
    assert_eq!(
        scene.ingest_ordinary(second),
        JournalDisposition::OrdinaryCounted
    );
    let image_c = ImageIdentity {
        task_cookie: COOKIE + 12,
        exec_id: EXEC,
    };
    let mut third = ordinary_for(&anchor, 0);
    third.slot = 99;
    third.image = image_c;
    third.target_function = getinfo;
    assert_eq!(scene.ingest_ordinary(third), JournalDisposition::Refused);
    let mut other = AttestationFixture::new(image_c);
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::ImageTainted)
    );
    // A journal record for a fourth image refuses the same way,
    // before any dispatch.
    let fourth = begin_bytes_image(5, 1, create, 0, (COOKIE + 13, EXEC));
    assert_eq!(scene.ingest(&fourth), JournalDisposition::Refused);
    // Tracked images still attest and seal.
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE,
        0,
        ENTRY_NS + 50,
    ));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("tracked image seals under a full table");
}

#[test]
fn object_journal_void_fence_is_monotonic() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An unregistered key fences adapter-side only: the void reports
    // no model effects, and births below the fence refuse.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(failure.effects.effects.is_empty());
    let fence = scene.adapter.stream.consumed_through;
    assert_eq!(fence, 2);
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);

    // A second void raises the fence; resumption names the latest
    // one, and floors survive the void.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("first void refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert!(has_effect(&failure.effects, "retired"));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let frontier = scene.adapter.consumed_frontier();
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("second void refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        2,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the latest fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    let fresh = begin_bytes(1, 9, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    // The voids cleared admission claims: re-attest for the new history.
    scene.attest();
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        3,
        scene.closure_generation(),
    );
    let success = scene.seal(&resume).expect("resumption names the fence");
    assert_eq!(success.prefix.birth_cut(), 3);
    assert_eq!(success.prefix.bootstrap_cut(), Some(4));
    assert_eq!(success.prefix.settled().len(), 1);
}

/// A call whose beginning went with a lost stretch is remembered until its end
/// is read. If no end comes, it leaves with its program: the next program of
/// the process and other processes keep theirs.
#[test]
fn object_journal_forgets_the_running_calls_of_ended_programs() {
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let other = (COOKIE + 1, EXEC);
    let next = (COOKIE, EXEC + 1);
    for n in 0..3u64 {
        scene.adapter.note_derived_absence((COOKIE, EXEC), (n, n), destroy);
    }
    scene.adapter.note_derived_absence(other, (7, 7), destroy);
    assert!(scene.adapter.unseen_call_hides_keys((COOKIE, EXEC)));

    scene.ingest(&begin_bytes_image(1, 1, function_id("C_OpenSession"), 0, next));
    assert!(!scene.adapter.unseen_call_hides_keys((COOKIE, EXEC)));
    assert_eq!(scene.adapter.taint.derived_absent.len(), 1, "of the other process");

    scene.adapter.note_derived_absence(next, (8, 8), destroy);
    scene.adapter.forget_running_calls_of(COOKIE);
    assert!(!scene.adapter.unseen_call_hides_keys(next));
    assert!(scene.adapter.unseen_call_hides_keys(other));
    scene.adapter.forget_running_calls_of(COOKIE + 1);
    assert_eq!(scene.adapter.taint.derived_absent.len(), 0);
}

/// Only a call that can free a handle hides the keys, and only until its end.
#[test]
fn object_journal_only_a_running_call_that_can_free_a_handle_hides_keys() {
    let mut scene = Scene::new(image_default());
    let image = (COOKIE, EXEC);
    for name in ["C_OpenSession", "C_CreateObject", "C_SignInit", "C_Login", "C_Initialize"] {
        scene.adapter.note_derived_absence(image, (1, 1), function_id(name));
        assert!(!scene.adapter.unseen_call_hides_keys(image), "{name}");
    }
    for n in 2..4u64 {
        scene
            .adapter
            .note_derived_absence(image, (n, n), function_id("C_CloseSession"));
    }
    scene.adapter.take_derived_absence(image, (2, 2));
    assert!(scene.adapter.unseen_call_hides_keys(image), "one still runs");
    scene.adapter.take_derived_absence(image, (3, 3));
    assert!(!scene.adapter.unseen_call_hides_keys(image));
}

/// A call that had returned before its beginning was dropped is over.
#[test]
fn object_journal_a_returned_call_is_not_remembered_as_running() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_DESTROY;
    let mut scene = Scene::new(image_default());
    let destroy = function_id("C_DestroyObject");
    let mut done = begin_bytes(1, 1, destroy, 0);
    put_u64(&mut done, 88, 0x9090_9090_9090_9090);
    done[126] = 1;
    scene.ingest(&done);
    scene.ingest(&end_bytes(&done, OBJECT_ACTION_DESTROY, 0, ENTRY_NS + 50));
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert!(!scene.adapter.unseen_call_hides_keys((COOKIE, EXEC)));

    let mut scene = Scene::new(image_default());
    scene.ingest(&begin_bytes(1, 1, destroy, 0));
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert!(scene.adapter.unseen_call_hides_keys((COOKIE, EXEC)));
}
