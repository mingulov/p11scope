
#[test]
fn object_journal_birth_after_h3_void_respects_fence() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // An H3 loss voids the registered key. A later birth for a key
    // that did not exist at the void, naming a cut below the void,
    // must refuse: its claimed-complete interval includes the loss.
    // Absence resumption exactly at the fence stays sound.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Shed call for X: observed (ordinal 3) while X's key is
    // unregistered, then lost to the H3 void below.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(failure.h3_voided, Some(6));
    // New history for X above the void: ordinals 4-5.
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    // X's key is bound only after the void.
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    // An exec-marker birth below the fence refuses at attestation.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::ExecMarker,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // The seal refuses the same cut even when attestation is bypassed.
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    // Absence below the fence refuses as well.
    assert_eq!(
        BootstrapReceipt::attest(
            &scene.adapter,
            &SessionBirthGrant::scripted(
                x_proof,
                BirthKind::AbsenceAppearance,
                0,
                scene.closure_generation()
            )
        ),
        Err(BirthRefusal::BelowVoidFence)
    );
    // Absence exactly at the fence resumes and seals the new history.
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::AbsenceAppearance,
            3,
            scene.closure_generation(),
        ),
    )
    .expect("absence at the fence attests");
    let success = scene.seal(&resume).expect("absence at the fence seals");
    assert_eq!(success.prefix.settled().len(), 1);
}

/// A pending key hit by H3 loss degrades to a named per-key gap
/// instead of voiding the whole view with no per-key accounting.
/// Twin for the stub-provider live repro (147/147 joined, yet
/// void_audit=1 H3Loss keys_total=1 keys_pending=1 r4 zeros v1
/// unavailable 0 rows; SoftHSM control yields v7 rows): one
/// never-sealed key, one H3 loss, staged history present.
#[test]
fn object_journal_pending_key_h3_loss_degrades_per_key() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (before.keys_total, before.keys_pending),
        (1, 1),
        "one attested-but-unsealed key pends before the loss"
    );
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the pending key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.audit_h3_loss),
        (1, 1),
        "the audit void still counts for safety"
    );
    assert_eq!(
        (after.keys_total, after.keys_pending),
        (1, 1),
        "the single key stays pending, never refused or tainted"
    );
    let projected = scene.model.project();
    assert!(
        projected.gap(super::ObjectGap::OutcomeLost) >= 1,
        "the pending key's loss lands as a named per-key model gap, not a silent whole-view void"
    );
}

#[test]
fn h3_loss_counts_each_affected_key_exactly_once() {
    // One H3 loss increments OutcomeLost exactly once per affected
    // key, whether the key is genuinely unregistered (never
    // sealed) or registered with cleared bootstrap pins (reseed
    // cleared them, so the key reads pending but already holds a
    // model domain). Counting through both the registered fence
    // pass and the pending pass would overstate the loss.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    // Genuinely unregistered: never sealed, so only the pending
    // pass can count it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the pending key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one unregistered key counts exactly one loss"
    );
    // Registered with cleared pins: sealed once (model domain
    // held), then the production reseed primitive cleared its
    // pins, so it reads pending and registered at once.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    scene.adapter.clear_bootstraps_for_reseed(COOKIE, EXEC);
    let state = scene.adapter.domains.keys.get(&proof.key).expect("sealed key");
    assert!(
        state.bootstraps.is_empty() && state.model_registered,
        "the key reads pending and registered after the reseed clear"
    );
    let frontier = scene.adapter.consumed_frontier();
    let before = scene.model.project().gap(super::ObjectGap::OutcomeLost);
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss refuses the cleared-pin key");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        scene.model.project().gap(super::ObjectGap::OutcomeLost) - before,
        1,
        "one cleared-pin registered key counts exactly one loss"
    );
}

/// A novelty-broken birth reseeds only when its pre-cut history is
/// fenced and its image is clean: after an H3 void, the same image
/// (old affecting history at/below the fence, never tainted) may
/// fall back to attach-observed at a new cut; an untracked image, a
/// tainted image, or unfenced pre-cut history (no void yet) never
/// reseeds — the shed-then-bind refusal without a lift stays.
#[test]
fn object_journal_novelty_broken_reseed_needs_fenced_clean_history() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Unfenced pre-cut history never reseeds (no void yet).
    assert!(
        !scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "unfenced pre-cut history never reseeds"
    );
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    // Fenced clean history reseeds: the same image and the shed
    // image both sit at/below the fence with no taint.
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "fenced clean history reseeds"
    );
    assert!(
        scene
            .adapter
            .novelty_broken_reseed_eligible((x_image.task_cookie, x_image.exec_id)),
        "a fenced shed image reseeds"
    );
    // An untracked image never reseeds.
    assert!(
        !scene
            .adapter
            .novelty_broken_reseed_eligible((COOKIE + 99, EXEC)),
        "an untracked image never reseeds"
    );
    // A tainted image never reseeds, even when fenced.
    scene.adapter.taint_image_for_test((COOKIE, EXEC));
    assert!(
        !scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "a tainted image never reseeds"
    );
}

#[test]
fn object_journal_reseed_eligible_with_post_void_affecting_call_still_uncovered() {
    // Eligibility compares only the image's FIRST affecting call
    // against the void watermark: an affecting call staged after
    // the void but before any new cut does not change the answer.
    // That coarseness is safe because the fallback birth's seal
    // still refuses uncovered staged history (birth_covers_staged):
    // the eligibility gate admits the attempt, the seal gates the
    // proof.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.voided_through_for_test();
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "precondition: fenced clean history reseeds"
    );
    // An affecting call after the void but before any new cut.
    let late = begin_bytes(2, 1, create, 0);
    assert_eq!(scene.ingest(&late), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes(&late, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.attest_function("C_CreateObject");
    scene.prepare_claims();
    assert!(
        scene.adapter.stream.consumed_through > fence,
        "precondition: the late call sits above the void watermark"
    );
    assert!(
        scene.adapter.novelty_broken_reseed_eligible((COOKIE, EXEC)),
        "a post-void affecting call does not change eligibility"
    );
    let live = scene.adapter.live_keys_for_image((COOKIE, EXEC));
    assert!(
        !scene.adapter.birth_covers_staged(
            y_proof.key,
            &live,
            (COOKIE, EXEC),
            scene.adapter.stream.consumed_through,
        ),
        "the staged post-void history still blocks any seal at/above it"
    );
}

#[test]
fn object_journal_seal_below_fence_counts_ending() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Failure twin: a seal whose receipt cut sits below the void fence
    // refuses as BootstrapMismatch through the fence arm and counts
    // exactly one below-fence ending. Setup mirrors
    // object_journal_birth_after_h3_void_respects_fence, which is known
    // to reach the fence check with an otherwise-valid receipt.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        0,
        "no below-fence seal has run yet"
    );
    let scripted = BootstrapReceipt::scripted(
        x_proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let refused = scene
        .seal_explicit(
            &audit,
            &scripted,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&scripted),
        )
        .expect_err("seal below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        1,
        "the fence arm counts its own ending"
    );
}

#[test]
fn object_journal_seal_at_fence_ignores_healthy_seal() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Healthy twin: a seal whose receipt cut sits exactly at the void
    // fence seals successfully and counts no below-fence ending.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let _ = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    let x_begin = begin_bytes_image(2, 1, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest(&x_begin);
    let x_end = end_bytes(&x_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&x_end), JournalDisposition::EndStaged);
    let mut x_fixture = AttestationFixture::new(x_image);
    let x_proof = scene.admit_other_end(&mut x_fixture, "C_CreateObject", &x_end);
    let resume = BootstrapReceipt::attest(
        &scene.adapter,
        &SessionBirthGrant::scripted(
            x_proof,
            BirthKind::AbsenceAppearance,
            3,
            scene.closure_generation(),
        ),
    )
    .expect("absence at the fence attests");
    let _ = scene.seal(&resume).expect("absence at the fence seals");
    assert_eq!(
        scene.adapter.joint_void_diagnosis().seal_below_fence,
        0,
        "a healthy at-fence seal counts no below-fence ending"
    );
}

#[test]
fn object_journal_audit_void_counts_audit_not_breaks() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Failure twin: an H3-loss seal refusal voids through reject_audit
    // (fence plus dropped staged custody) and counts exactly one audit
    // void, leaving both break counters at zero. Setup mirrors
    // object_journal_seal_below_fence_counts_ending through the void.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 3);
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.void_audit, after.break_dispose, after.break_ingest),
        (1, 0, 0),
        "the audit void counts as audit, never as a break"
    );
}

#[test]
fn object_journal_audit_void_split_counts_each_subcause() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Scope-round instrumentation: each reject_audit void gap counts in
    // its own split bucket. One fresh scene per gap; the H3Loss leg
    // mirrors object_journal_audit_void_counts_audit_not_breaks (shed
    // setup plus scripted_h0 loss), the rest use the minimal seal setup
    // since the audit check voids before any domain check runs.
    fn split(scene: &Scene) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
        let after = scene.adapter.joint_void_diagnosis();
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.audit_h3_loss,
            after.audit_discarded,
            after.audit_malformed,
            after.audit_counter_unprovable,
            after.audit_fault_unreadable,
            after.audit_resource_unavailable,
            after.void_audit,
        )
    }
    // (gap, craft): craft mutates a clean scene audit into this gap's
    // evidence. FaultChanged moves within one collection (chain).
    type AuditCraft = fn(&mut JournalAuditReceipt);
    let cases: [(JournalGap, AuditCraft); 6] = [
        (JournalGap::FaultChanged, |audit| audit.fault_after = 8),
        (JournalGap::Malformed, |audit| audit.malformed_delta = 1),
        (JournalGap::Discarded, |audit| audit.discarded_delta = 1),
        (JournalGap::CounterUnprovable, |audit| {
            audit.counter_error = true
        }),
        (JournalGap::FaultUnreadable, |audit| {
            audit.fault_error = Some(FaultReadError::Unreadable)
        }),
        (JournalGap::ResourceUnavailable, |audit| {
            audit.resource_refused = true
        }),
    ];
    for (gap, craft) in cases {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let mut audit = scene.audit();
        craft(&mut audit);
        let failure = scene
            .seal_explicit(
                &audit,
                &bootstrap,
                frontier,
                SessionBirthEvidence::scripted_for_receipt(&bootstrap),
            )
            .expect_err("crafted audit evidence voids");
        assert_eq!(failure.gap, gap, "the crafted evidence names its gap");
        let expected = match gap {
            JournalGap::FaultChanged => (1, 0, 0, 0, 0, 0, 0, 0, 1),
            JournalGap::Malformed => (0, 0, 0, 0, 1, 0, 0, 0, 1),
            JournalGap::Discarded => (0, 0, 0, 1, 0, 0, 0, 0, 1),
            JournalGap::CounterUnprovable => (0, 0, 0, 0, 0, 1, 0, 0, 1),
            JournalGap::FaultUnreadable => (0, 0, 0, 0, 0, 0, 1, 0, 1),
            JournalGap::ResourceUnavailable => (0, 0, 0, 0, 0, 0, 0, 1, 1),
            _ => unreachable!("table holds void gaps only"),
        };
        assert_eq!(
            split(&scene),
            expected,
            "the {gap:?} void counts in its own bucket only"
        );
    }
    // H3Loss needs the shed setup plus a scripted loss barrier.
    let mut scene = Scene::new(image_default());
    let y_proof = scene.attest();
    let create = function_id("C_CreateObject");
    let y_begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&y_begin);
    scene.ingest(&end_bytes(&y_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
    let y_bootstrap = scene.bootstrap(y_proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let loss = JournalAuditReceipt::scripted_h0(
        7,
        7,
        None,
        0,
        H3DispositionEvidence::scripted_loss(2),
        scene.closure_generation(),
        6,
    );
    let failure = scene
        .seal_explicit(
            &loss,
            &y_bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&y_bootstrap),
        )
        .expect_err("H3 loss voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(
        split(&scene),
        (0, 0, 1, 0, 0, 0, 0, 0, 1),
        "the H3Loss void counts in its own bucket only"
    );
}

#[test]
fn object_journal_audit_void_fault_changed_split_pins_chain_vs_reread() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // The FaultChanged site split: a move the collection audit sees
    // (within one collection or between two) counts as chain, while a
    // move only the seal-time re-read sees counts as reread. Clean
    // moves absorb (no void); only denied moves (in-bracket,
    // regressed) void and count the void split. The seal-path
    // re-read shape (baseline pinned, audit clean, cell moved) is
    // pinned end-to-end by the fanout twin; here the audit-time
    // re-read plus both chain shapes land through real seals.
    fn split(scene: &Scene) -> (u64, u64, u64) {
        let after = scene.adapter.joint_void_diagnosis();
        (
            after.audit_fault_changed_chain,
            after.audit_fault_changed_reread,
            after.void_audit,
        )
    }
    fn absorbed(scene: &Scene) -> (u64, u64) {
        (
            scene.adapter.diagnosis.audit_fault_absorbed_chain,
            scene.adapter.diagnosis.audit_fault_absorbed_reread,
        )
    }
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene
        .seal(&bootstrap)
        .expect("clean seal pins the baseline");
    assert_eq!(scene.adapter.audit.last_fault, Some(7));
    // Chain between collections: the audit opens where the last seal did
    // not close.
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let failure = scene
        .seal_explicit(
            &reaudit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("between-collection move waits past its absorb");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        absorbed(&scene),
        (1, 0),
        "the between-collection move absorbs as chain"
    );
    assert_eq!(split(&scene), (0, 0, 0), "the absorb voids nothing");
    // Audit-time re-read on the pinned baseline: the collection is clean
    // but the seal-time cell already moved.
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    let frontier = scene.adapter.consumed_frontier();
    let mut reaudit = scene.audit();
    reaudit.fault_before = 8;
    reaudit.fault_after = 8;
    let moved = ScriptedFaultCell::steady(9);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &reaudit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect_err("seal-time move waits past its absorb");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        absorbed(&scene),
        (1, 1),
        "the seal-time move absorbs as reread beside the chain absorb"
    );
    assert_eq!(split(&scene), (0, 0, 0), "the absorb voids nothing");
    // Audit-time re-read on a fresh baseline: no pinned epoch, same
    // absorb bucket, and the fresh key converts past it.
    let mut fresh = Scene::new(image_default());
    let proof = fresh.attest();
    let begin = begin_bytes(1, 1, create, 0);
    fresh.ingest(&begin);
    fresh.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = fresh.bootstrap(proof, 0);
    let frontier = fresh.adapter.consumed_frontier();
    let audit = fresh.audit();
    let moved = ScriptedFaultCell::steady(8);
    fresh
        .adapter
        .seal(
            &mut fresh.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("seal-time move absorbs and converts on a fresh baseline");
    assert_eq!(
        absorbed(&fresh),
        (0, 1),
        "the fresh-baseline re-read absorbs as reread, not chain"
    );
    assert_eq!(split(&fresh), (0, 0, 0), "the absorb voids nothing");
    assert_eq!(fresh.adapter.audit.last_fault, Some(8));
    // Denied moves still void and count the void split: an
    // in-bracket move voids as chain.
    let frontier = scene.adapter.consumed_frontier();
    let bracket = JournalAuditReceipt::scripted(
        9,
        10,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &bracket,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("in-bracket move voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert_eq!(
        split(&scene),
        (1, 0, 1),
        "the in-bracket move voids as chain"
    );
    assert_eq!(absorbed(&scene), (1, 1), "the void absorbs nothing");
    assert_eq!(scene.adapter.audit.last_fault, Some(10));
    // A regressed seal-time cell voids as reread without moving
    // the pin back.
    let frontier = scene.adapter.consumed_frontier();
    let audit = JournalAuditReceipt::scripted(
        10,
        10,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let regressed = ScriptedFaultCell::steady(9);
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &regressed,
        )
        .expect_err("regressed cell voids");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    assert_eq!(
        split(&scene),
        (1, 1, 2),
        "the regressed move voids as reread beside the chain void"
    );
    assert_eq!(absorbed(&scene), (1, 1), "the void absorbs nothing");
    assert_eq!(scene.adapter.audit.last_fault, Some(10));
    let after = scene.adapter.joint_void_diagnosis();
    assert_eq!(
        after.audit_fault_changed_chain
            + after.audit_fault_changed_reread
            + after.audit_h3_loss
            + after.audit_discarded
            + after.audit_malformed
            + after.audit_counter_unprovable
            + after.audit_fault_unreadable
            + after.audit_resource_unavailable,
        after.void_audit,
        "the split buckets sum to the audit-void total"
    );
}
