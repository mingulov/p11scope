
#[test]
fn scoped_preserve_taints_unclaimed_shared_abandonment() {
    // Two live keys share an image, but neither claims the
    // staged collision abandonment: with no live claimant to
    // doom, the image taints instead, and neither key is
    // refused.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let first = harness.attest();
    let mut other_fixture = AttestationFixture::new(image_default());
    let other_admitted = other_fixture.admit_session_function(SESSION, "C_CreateObject");
    let second = harness
        .owner
        .adapter_mut()
        .attest_key(&other_admitted)
        .expect("sibling key attests");
    assert_ne!(first.key, second.key, "the twin covers two keys");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert!(
        harness.owner.adapter().key_is_live(first.key)
            && harness.owner.adapter().key_is_live(second.key),
        "precondition: both keys are live before the void"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = first.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness
            .owner
            .adapter()
            .image_tainted_for_test((COOKIE, EXEC)),
        "the unclaimed abandonment taints its image"
    );
    assert!(
        !harness.owner.adapter().proof_refused_for_test(first)
            && !harness.owner.adapter().proof_refused_for_test(second),
        "taint precedence refuses neither key"
    );
    assert!(
        harness.owner.adapter().staged.open.is_empty(),
        "the drained image keeps no opens"
    );
}

#[test]
fn scoped_preserve_taint_takes_precedence_over_competing_doom() {
    // Codex fix4-review finding 2 (folded in fix6): one
    // collision abandonment named by the stuck key competes with
    // an unclaimed collision abandonment on the same shared
    // image. Taint takes precedence: the image taints and
    // neither key is refused — the stuck key's doom decision
    // must not land on a tainted image. Mutating calls only:
    // neutral abandonments skip preservation since fix5, so the
    // unclaimed shape uses a second mutating function no claim
    // names.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::JointVoidScope;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    let stuck_first = harness.attest();
    let stuck_proof = harness.attest();
    assert_eq!(
        stuck_first.key, stuck_proof.key,
        "the twin pairs two claims on one stuck key"
    );
    let mut sibling_fixture = AttestationFixture::new(image_default());
    let sibling_admitted = sibling_fixture.admit_session_function(SESSION, "C_CreateObject");
    let sibling_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&sibling_admitted)
        .expect("sibling key attests");
    assert_ne!(
        stuck_proof.key, sibling_proof.key,
        "the twin covers two distinct keys"
    );
    // The claimed shape: a session create the stuck key names.
    let mut begin = begin_bytes(1, 1, create, 0);
    put_u64(&mut begin, 80, SESSION);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(
        harness.ingest(&abandon_bytes(
            1,
            1,
            JOURNAL_REASON_ENTRY_COLLISION,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged,
        "the claimed collision abandonment stages"
    );
    // The unclaimed shape: a destroy no claim names (neither
    // key attested it, and every claim names a create).
    let unclaimed = begin_bytes(1, 2, destroy, 0);
    assert_eq!(
        harness.ingest(&unclaimed),
        JournalDisposition::BeginAdmitted
    );
    assert_eq!(
        harness.ingest(&abandon_bytes(
            1,
            2,
            JOURNAL_REASON_ENTRY_COLLISION,
            (COOKIE, EXEC)
        )),
        JournalDisposition::AbandonStaged,
        "the unclaimed collision abandonment stages"
    );
    harness.prepare_claims();
    let image = (COOKIE, EXEC);
    assert!(
        harness.owner.adapter().key_is_live(stuck_proof.key),
        "precondition: the stuck key is live before the void"
    );
    assert!(
        harness.owner.adapter().key_is_live(sibling_proof.key),
        "precondition: the sibling key is live before the void"
    );
    let live = harness.owner.adapter().live_keys_for_image(image);
    assert_eq!(live.len(), 2, "precondition: both keys share liveness");
    let abandoned: Vec<StagedShape> = harness
        .owner
        .adapter()
        .staged.open
        .values()
        .filter(|entry| entry.abandon.is_some())
        .map(shape_of_entry)
        .collect();
    assert_eq!(abandoned.len(), 2, "precondition: two abandonments stage");
    let mut namings: Vec<Vec<JournalDomainKey>> = abandoned
        .iter()
        .map(|shape| {
            harness
                .owner
                .adapter()
                .claimants_naming(shape)
                .map(|m| {
                    m.iter()
                        .filter(|(key, ordinals)| !ordinals.is_empty() && live.contains(key))
                        .map(|(key, _)| *key)
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();
    namings.sort();
    assert_eq!(
        namings,
        vec![vec![], vec![stuck_proof.key]],
        "precondition: one shape names only the stuck key, the other names nobody"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = stuck_proof.key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    assert_eq!(
        harness.owner.void_ingest_break(),
        Ok(true),
        "the scoped void applies"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    assert!(
        !harness.owner.adapter().proof_refused_for_test(stuck_proof),
        "taint precedence refuses not even the named stuck key"
    );
    assert!(
        !harness
            .owner
            .adapter()
            .proof_refused_for_test(sibling_proof),
        "the unclaimed sibling stays unrefused"
    );
}

/// Attest `n` distinct live keys on the default image through
/// genuine admissions (one fixture per key: distinct native
/// domains share the image). Fixtures stay alive for the test;
/// proofs are in attestation order. No seal runs between
/// attestations, so no key converts and the image-sealed arm
/// stays quiet.
fn attest_image_keys(
    harness: &mut OwnerHarness,
    n: usize,
) -> (Vec<JournalDomainProof>, Vec<AttestationFixture>) {
    let mut proofs = Vec::with_capacity(n);
    let mut fixtures = Vec::with_capacity(n);
    for _ in 0..n {
        let mut fixture = AttestationFixture::new(image_default());
        let admitted = fixture.admit_session_function(SESSION, "C_CreateObject");
        let proof = harness
            .owner
            .adapter_mut()
            .attest_key(&admitted)
            .expect("key attests");
        fixtures.push(fixture);
        proofs.push(proof);
    }
    let mut keys: Vec<JournalDomainKey> = proofs.iter().map(|proof| proof.key).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), n, "every attestation mints a distinct key");
    (proofs, fixtures)
}

#[test]
fn scoped_preserve_basis_builds_one_key_per_credit() {
    // Fix7 machine twin (Codex fix4 finding 1): 65 live keys
    // share one image with a single unclaimed mutating
    // abandonment. The scoped void must build the preservation
    // liveness basis one key per recovery credit -- never
    // snapshotting all 65 in one unit -- then taint the image
    // with no key refused.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 65);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    for proof in &proofs {
        assert!(
            harness.owner.adapter().key_is_live(proof.key),
            "precondition: every key is live before the void"
        );
    }
    assert_eq!(
        harness.owner.adapter().live_keys_for_image(image).len(),
        65,
        "precondition: one image holds 65 live keys"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proofs[0].key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let mut saw_partial = false;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, done) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built,
                "the basis never shrinks ({prev_built} -> {built})"
            );
            assert!(
                built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            saw_partial |= built > 0 && !done;
            prev_built = built;
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert!(
        saw_partial,
        "the 65-key basis builds incrementally across credits"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
    }
    assert!(
        harness.owner.adapter().staged.open.is_empty(),
        "the drained image keeps no opens"
    );
}

#[test]
fn scoped_taint_overflow_marks_one_key_per_credit_with_immediate_refusal() {
    // Fix7 machine twin (Codex fix4 finding 1): with the taint
    // set already full, tainting a 65-key image must publish
    // the irreversible image refusal first and then mark keys
    // one per recovery credit. A healthy second image keeps
    // custody throughout.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let limits = JournalLimits {
        image_sightings: 2,
        ..JournalLimits::policy()
    };
    let mut harness = OwnerHarness::new_with_limits(image_default(), limits);
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let healthy = (COOKIE + 20, EXEC);
    let (proofs, mut fixtures) = attest_image_keys(&mut harness, 65);
    let mut healthy_fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: healthy.0,
        exec_id: healthy.1,
    });
    let healthy_admitted = healthy_fixture.admit_session_function(SESSION, "C_CreateObject");
    let healthy_proof = harness
        .owner
        .adapter_mut()
        .attest_key(&healthy_admitted)
        .expect("healthy key attests");
    fixtures.push(healthy_fixture);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    let healthy_begin = begin_bytes_image(2, 1, create, 0, healthy);
    assert_eq!(
        harness.ingest(&healthy_begin),
        JournalDisposition::BeginAdmitted,
        "the healthy image stages its own call"
    );
    harness
        .owner
        .adapter_mut()
        .taint_image_for_test((COOKIE + 10, EXEC));
    harness
        .owner
        .adapter_mut()
        .taint_image_for_test((COOKIE + 11, EXEC));
    assert_eq!(
        harness.owner.adapter().taint.tainted_images.len(),
        2,
        "precondition: the taint set is full before the void"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(image),
        "precondition: the 65-key image is untainted before the void"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proofs[0].key;
    harness.owner.break_scoped_after_running_abandon(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let marked = |harness: &OwnerHarness| {
        harness
            .owner
            .adapter()
            .domains.keys
            .iter()
            .filter(|(key, state)| (key.cookie, key.exec) == image && state.tainted)
            .count()
    };
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let mut prev_marked = 0usize;
    let mut refused_at: Option<u64> = None;
    let mut marked_at_refusal = 0usize;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, _) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built && built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            prev_built = built;
            let now_marked = marked(&harness);
            assert!(
                now_marked >= prev_marked && now_marked - prev_marked <= 1,
                "one credit marks at most one overflow key ({prev_marked} -> {now_marked})"
            );
            prev_marked = now_marked;
            if refused_at.is_none() && harness.owner.adapter().image_tainted_for_test(image) {
                refused_at = Some(calls);
                marked_at_refusal = now_marked;
            }
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the probe takes the scoped branch"
    );
    let refused_at = refused_at.expect("the overflow publishes its refusal");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert!(
        marked_at_refusal <= 1,
        "the refusal lands before the marks (poll {refused_at} marked {marked_at_refusal})"
    );
    assert_eq!(
        marked(&harness),
        65,
        "every overflowed key is eventually marked"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
    }
    assert!(
        harness.owner.adapter().key_is_live(healthy_proof.key),
        "the healthy image keeps a live key"
    );
    assert!(
        !harness.owner.adapter().image_tainted_for_test(healthy),
        "the healthy image stays untainted"
    );
    assert!(
        harness.owner.adapter().staged.open.contains_key(&(2, 1)),
        "the healthy image keeps its staged call"
    );
}

/// Drive one owner void to completion under `per_poll` credits,
/// asserting no poll charges model rows past its credit. Returns the
/// poll count and the per-poll model row maximum.
fn drive_void_counting_model_rows(harness: &mut OwnerHarness, per_poll: usize) -> (usize, usize) {
    use super::joint_driver::RecoveryProgress;
    let mut polls = 0usize;
    let mut max_rows = 0usize;
    loop {
        let before = harness.owner.model().test_retire_units();
        let mut budget = per_poll;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        let rows = harness.owner.model().test_retire_units() - before;
        assert!(
            rows <= per_poll,
            "a poll retires at most its credit of model rows"
        );
        max_rows = max_rows.max(rows);
        polls += 1;
        assert!(polls < 100_000, "the bounded void always terminates");
        if let RecoveryProgress::Done(voided) = progress {
            assert!(voided, "the void applies");
            return (polls, max_rows);
        }
    }
}

/// I3, stream fence: one registered key holding 97 model sessions,
/// views and tickets. The stream fence publishes the key's fence and
/// then retires its model rows one leaf unit each across credits,
/// never the whole domain under the key's single unit, and still
/// delivers every retirement effect in the failure.
#[test]
fn stream_fence_retires_one_keys_model_rows_per_credit() {
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, max_rows) = drive_void_counting_model_rows(&mut harness, 64);
    assert!(polls > 1, "97 model rows never retire under one credit");
    assert!(max_rows > 1, "the rows really ran through the cursor");
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the void carries its failure");
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    let retired = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::Retired { .. }))
        .count();
    assert_eq!(
        (ended, retired),
        (97, 97),
        "every row's retirement publishes"
    );
}

/// I3, preserve doom: the same 97-row registered key doomed by an
/// unbounded mutating abandonment during a stream void. Its refusal
/// publishes first; its model rows then retire across credits.
#[test]
fn stream_doom_retires_one_keys_model_rows_per_credit() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, _) = drive_void_counting_model_rows(&mut harness, 64);
    assert!(polls > 2, "doom plus fence rows span several credits");
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof)
            || harness
                .owner
                .adapter()
                .image_tainted_for_test((COOKIE, EXEC)),
        "the abandonment's refusal sticks"
    );
    assert_eq!(harness.owner.model().project().usage.pending_calls, 0);
}

/// I3, unlocalized raw refusal: one registered key holding 97 model
/// rows. The disposal decision publishes the invalidation and the
/// refusal plan only; the Idle void driver then refuses the key and
/// retires its rows one leaf unit each across credits, and the
/// finished result (every row's retirement plus the all-key scope)
/// waits for the negative frame that carries the raw failure.
/// Site twin (disposed raw, localized): an image that already
/// carries fenced quarantine evidence becomes permanently tainted
/// when disposed raw content refuses it, so a void past the old
/// fence lifts nothing.
#[test]
fn localized_raw_refusal_permanentizes_a_fenced_taint() {
    let mut harness = OwnerHarness::new(image_default());
    let image = (0x5151, 0x5252);
    harness
        .owner
        .adapter_mut()
        .note_image_taint_at(image, Some(3), None);
    assert_eq!(
        harness.owner.adapter().taint_evidence_for_test(image),
        Some(Some(3))
    );
    {
        let (adapter, model) = harness.owner.parts();
        let _ = adapter.refuse_disposed_raw_deferred(
            model,
            std::iter::once(image),
            false,
            JournalGap::Malformed,
        );
    }
    let adapter = harness.owner.adapter_mut();
    assert_eq!(
        adapter.taint_evidence_for_test(image),
        Some(None),
        "disposed raw content is unknown effects: permanent"
    );
    *adapter.stream.voided_through.edit() = 1_000;
    assert!(!adapter.taint_lifts_at_fence_for_test(image));
    assert!(!adapter.lift_fenced_image_taint(image));
    assert!(adapter.is_tainted(image));
}

#[test]
fn unlocalized_raw_refusal_retires_rows_per_credit() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let before = harness.owner.model().test_retire_units();
    let failure = {
        let (adapter, model) = harness.owner.parts();
        adapter.refuse_disposed_raw_deferred(model, std::iter::empty(), true, JournalGap::Malformed)
    };
    let inline = harness.owner.model().test_retire_units() - before;
    assert!(
        inline <= SCOPED_RECOVERY_SLICE,
        "the disposal decision runs at most one credit inline ({inline} rows)"
    );
    assert!(harness.owner.adapter().invalidated_for_test());
    assert!(failure.effects.effects.is_empty());
    let mut polls = 0usize;
    loop {
        let rows = harness.owner.model().test_retire_units();
        let mut budget = 64usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded driver never refuses its own budget");
        let rows = harness.owner.model().test_retire_units() - rows;
        assert!(rows <= 64, "a poll retires at most its credit of rows");
        polls += 1;
        assert!(polls < 10_000, "the deferred refusal always terminates");
        if progress != RecoveryProgress::Yielded {
            break;
        }
    }
    assert!(polls > 1, "97 model rows never retire under one credit");
    assert!(!harness.owner.adapter().rejection_pending());
    assert!(harness.owner.adapter().proof_refused_for_test(proof));
    let ticket = harness
        .owner
        .adapter_mut()
        .take_raw_rejection()
        .expect("the raw refusal's ticket waits for its frame");
    let done = harness
        .owner
        .adapter_mut()
        .take_rejection(ticket)
        .expect("finished");
    let mut failure = failure;
    failure.fill_rejection(done);
    assert!(failure.affects_proof_for_test(&proof));
    assert!(
        failure.effects.effects.len() >= 97,
        "every row's retirement rides the raw failure"
    );
}

/// A stream break that aborts a scoped watchdog void mid-rows keeps
/// the effects the scoped void already applied: they ride the stream
/// void's failure with the rest, so each of the key's 97 sessions
/// ends exactly once in what the consumers receive.
#[test]
fn stream_break_carries_aborted_scoped_void_effects() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some(),
        "the scoped void is mid-rows"
    );
    harness.owner.adapter_mut().break_stream_for_test();
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    assert_eq!(ended, 97, "every session's end reaches the consumers once");
    let retired = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::Retired { .. }))
        .count();
    assert_eq!(
        retired, 97,
        "every view retirement, including those the aborted scoped void \
             gathered, reaches the consumers once"
    );
}

#[test]
fn stream_break_refused_reservation_keeps_partial_scoped_void_for_retry() {
    // A stream break that cannot reserve its storage yet must leave
    // the aborted scoped void (its standing retirement and the
    // effects it already applied) in place: the retry after the
    // pool frees publishes every view retirement and session end
    // exactly once.
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    harness.owner.adapter_mut().break_stream_for_test();
    let snapshot = harness.pool.snapshot();
    harness.pool.reference_set_limit(snapshot.charged_bytes);
    let mut budget = 64usize;
    assert!(
        matches!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Err(super::joint_driver::RawQuantumRefusal::Resource(_))
        ),
        "the stream takeover refuses while the pool is full"
    );
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some(),
        "a refused takeover keeps the aborted scoped void"
    );
    harness.pool.reference_set_limit(snapshot.limit_bytes);
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let count = |want: fn(&ObjectEffect) -> bool| {
        failure.effects.effects.iter().filter(|e| want(e)).count()
    };
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::Retired { .. })),
        97,
        "every view retirement reaches the consumers once after the retry"
    );
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::SessionEnded { .. })),
        97,
        "every session end reaches the consumers once after the retry"
    );
}
