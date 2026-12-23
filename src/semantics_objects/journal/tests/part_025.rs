
/// Fix3 B2: the dead-claim prune rebuilds the per-key claim
/// index in its existing recount pass — pruned keys leave the
/// index, and the full differential holds after.
#[test]
fn object_journal_claims_by_key_prune_rebuilds() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    let create = function_id("C_CreateObject");
    for (thread, end_ns) in [(1u64, ENTRY_NS + 50), (2u64, ENTRY_NS + 60)] {
        let call = begin_bytes(thread, 1, create, 0);
        scene.ingest(&call);
        scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, end_ns));
        let staged_event = scene
            .adapter
            .staged.open
            .values()
            .filter(|entry| entry.function == create)
            .max_by_key(|entry| entry.begin_ordinal)
            .expect("staged creation")
            .end
            .expect("staged END")
            .end
            .payload_base()
            .event;
        let admitted = scene
            .fixture
            .admit_original_event("C_CreateObject", staged_event);
        scene.adapter.attest_key(&admitted).expect("files");
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, 2, "two filed claims");
    assert_eq!(
        scene.adapter.claim_store.claims_by_key.get(&key_a).copied(),
        Some(2),
        "filing indexes both"
    );
    scene.adapter.check_claims_by_key();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert!(
        !scene.adapter.key_is_live(key_a),
        "the taint retires the key"
    );
    scene.adapter.prune_dead_claims_for_test();
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "the prune drops both");
    assert!(
        !scene.adapter.claim_store.claims_by_key.contains_key(&key_a),
        "pruned keys leave the index"
    );
    scene.adapter.check_claims_by_key();
}

/// Fix3 B2 structural pin: the mint body holds no history or
/// claim-store scan — no loop at all; the 0/1 doomed option
/// resolves through one `if let`. Comments stripped before
/// matching, so prose never trips it; reintroducing a scan
/// fails it.
#[test]
fn object_journal_uses_quorum_mint_has_no_history_scan() {
    let body = crate::test_support::split_sources::item_body(
        "src/semantics_objects/journal.rs",
        "JournalAdapter::mint_uses_successor",
    );
    let code: String = body
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        code.matches("if let Some(old) = doomed").count(),
        1,
        "the one doomed branch"
    );
    assert!(!code.contains("for "), "no loop at all");
    for banned in [
        ".iter()",
        ".values()",
        ".keys()",
        "image_keys.get",
        "image_keys().get",
        "claims.values",
        "claims.edit",
        "while ",
    ] {
        assert!(
            !code.contains(banned),
            "no scan construct ({banned}) in the mint"
        );
    }
}

/// Fix2 site table R2: quarantine-end retires a fenced live key
/// through the counted path — the mint records the end, flags
/// the dead-claim prune (every other retirement does; the flag's
/// proof needs it), and the retired key's unconverted claim
/// prunes while the fresh proof's claim stays.
#[test]
fn object_journal_retirement_quarantine_end_flags_prune() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let create = function_id("C_CreateObject");
    // Filler history, then an unconverted claim under the key.
    for thread in 1..=2u64 {
        let call = begin_bytes(thread, 1, create, 0);
        scene.ingest(&call);
        scene.ingest(&end_bytes(
            &call,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + thread,
        ));
    }
    let staged_old = scene
        .adapter
        .staged.open
        .values()
        .filter(|entry| entry.function == create)
        .max_by_key(|entry| entry.begin_ordinal)
        .expect("staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted_old = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_old);
    let filed_old = scene.adapter.attest_key(&admitted_old).expect("files");
    assert_eq!(filed_old.key, key_a, "old claim under the live key");
    // Fence-doom below fresh proof: the void sits under the next
    // ordinal, the fence is served at once (chain 0, wait 0).
    *scene.adapter.stream.voided_through.edit() = 2;
    scene
        .adapter
        .fence_destroyed_proof(&proof, 2)
        .expect("fallback fence lands");
    // Fresh establishing proof above the fence ends the
    // quarantine: the mint retires the fenced live latest.
    let fresh = begin_bytes(9, 1, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90));
    let staged_fresh = scene
        .adapter
        .staged.open
        .values()
        .filter(|entry| entry.function == create)
        .max_by_key(|entry| entry.begin_ordinal)
        .expect("staged fresh creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    assert!(
        scene
            .adapter
            .staged.open
            .values()
            .any(|entry| entry.begin_ordinal > 2 && entry.end.is_some()),
        "fresh proof sits above the fence"
    );
    let admitted_fresh = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_fresh);
    let proof_b = scene.adapter.attest_key(&admitted_fresh).expect("QE binds");
    assert_eq!(proof_b.key.incarnation, 1, "quarantine-end successor");
    assert!(!scene.adapter.key_is_live(key_a), "the fenced key retired");
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        1,
        "the end counts"
    );
    // The retired key's claim prunes; the fresh proof's stays.
    assert_eq!(scene.adapter.claim_store.claim_counts, 2, "both claims staged");
    scene.adapter.prune_dead_claims_for_test();
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 1,
        "only the retired key's claim prunes"
    );
}

/// Fix2 site table R3: a seal end (ambiguous Finalize proves no
/// completion) names DomainEnded, era-ends the key, and the dead
/// key's unconverted claim prunes.
#[test]
fn object_journal_retirement_seal_end_drops_unconverted_claim() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (mut scene, proof) = enriched_claim_scene(
        "C_Finalize",
        |_, facts| {
            facts.rv = pkcs11_types::CkRv::GENERAL_ERROR.0;
        },
        |_| {},
    );
    let key_a = proof.key;
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("the Finalize seal certifies");
    assert!(
        scene.adapter.key_is_live(key_a),
        "live until the later seal"
    );
    // An unconverted claim with its staging dropped (kept claims,
    // no open entry): invisible to seals, dead with the key. A
    // fresh thread: the finalize scene owns thread 1.
    let create = function_id("C_CreateObject");
    let call = begin_bytes(7, 7, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let staged_event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let filed = scene.adapter.attest_key(&admitted).expect("files");
    assert_eq!(filed.key, key_a, "claim under the live key");
    let native = scene
        .adapter
        .staged.open
        .iter()
        .find(|(_, entry)| entry.function == create)
        .map(|(native, _)| *native)
        .expect("the staged entry");
    assert!(
        scene.adapter.drop_open_for_test(native),
        "staging drops, claims keep"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "one unconverted claim");
    foreign_pad(&mut scene);
    let failure = scene.seal(&bootstrap).expect_err("ambiguity ends the era");
    assert_eq!(failure.gap, JournalGap::DomainEnded, "the end names");
    assert!(!scene.adapter.key_is_live(key_a), "the ended key retired");
    scene.adapter.prune_dead_claims_for_test();
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the retired key's claim prunes"
    );
}

/// Fix2 site table R5: a key taint (model surprise) marks the
/// key dead and its unconverted claim prunes.
#[test]
fn object_journal_retirement_key_taint_drops_unconverted_claim() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 1, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let staged_event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&admitted).expect("files");
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "one unconverted claim");
    scene.adapter.surprise_taint_key(key_a);
    assert!(!scene.adapter.key_is_live(key_a), "the tainted key retired");
    assert!(
        scene
            .adapter
            .domains.death_marks
            .get(&key_a)
            .is_some_and(|marks| marks.tainted),
        "the taint marks"
    );
    scene.adapter.prune_dead_claims_for_test();
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the retired key's claim prunes"
    );
}

/// Fix2 site table R6: an image taint retires every live key of
/// the image (flags untouched, liveness via the block) and their
/// unconverted claims prune. (The sweep rail — prune with a
/// typed expiry row — is pinned by the expiry tests.)
#[test]
fn object_journal_retirement_image_taint_drops_unconverted_claim() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 1, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let staged_event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&admitted).expect("files");
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "one unconverted claim");
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert!(scene.adapter.is_tainted((COOKIE, EXEC)), "the image taints");
    assert!(
        !scene.adapter.key_is_live(key_a),
        "the key retires on the block"
    );
    scene.adapter.prune_dead_claims_for_test();
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the retired key's claim prunes"
    );
}

/// Fix2 site table (shared C3/C4): retirement reaches neither
/// refused begins (image-keyed, already counted where they
/// park) nor converted calls (their claims left the store at
/// conversion). Only the still-unconverted claim orphans.
#[test]
fn object_journal_retirement_preserves_refused_and_converted() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let create = function_id("C_CreateObject");
    // One call converts fully (claim consumed).
    let call = begin_bytes(1, 1, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let staged_event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let proof1 = scene.adapter.attest_key(&admitted).expect("files");
    assert_eq!(proof1.key, key_a);
    scene.pending_claims.clear();
    let bootstrap = scene.bootstrap(proof1, 0);
    scene.seal(&bootstrap).expect("the call converts");
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "conversion consumed the claim"
    );
    // One refused begin parks (image-keyed, counted).
    let parked = begin_bytes(2, 1, create, 0);
    scene.ingest(&parked);
    let parked_begin = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged parked begin")
        .begin;
    scene
        .adapter
        .staged.refused
        .edit()
        .push(RefusedBegin::of_begin(7, &parked_begin, (COOKIE, EXEC)));
    // One unconverted claim files and stays.
    scene.ingest(&end_bytes(&parked, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let staged_parked = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.function == create)
        .expect("staged parked creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted_parked = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_parked);
    let filed = scene.adapter.attest_key(&admitted_parked).expect("files");
    assert_eq!(filed.key, key_a, "unconverted claim under the key");
    // Doom and mint: only the unconverted claim orphans.
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .fence_destroyed_proof(&proof, 7)
        .expect("fallback fence lands");
    let minted = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller))
        .expect("quorum mints past fenced-doomed live");
    assert_eq!(minted.retired, 1, "the doomed key retires");
    assert_eq!(
        minted.orphaned_claims, 1,
        "only the unconverted claim orphans"
    );
    assert_eq!(scene.adapter.staged.refused.len(), 1, "the refused begin parks on");
}

/// Serving a Births pass is one clock step however many fallback
/// fences are retained (INV-2: one Births credit pays one unit,
/// never a walk of the marks). 100 retained fences, past the
/// 64-unit slice, with waits 0 to 6 (some served at once, several
/// standing at the same time): each pass rewrites no mark, moves
/// the clock by exactly one, and every wait reads exactly its
/// remainder; served waits withhold nothing.
#[test]
fn fallback_backoff_pass_is_one_step_over_many_retained_fences() {
    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    const FENCES: u32 = 100;
    assert!(FENCES as usize > SCOPED_RECOVERY_SLICE);
    let wait_of = |index: u32| index % 7;
    let keys = (0..FENCES)
        .map(|index| JournalDomainKey {
            incarnation: proof.key.incarnation + 10 + index,
            ..proof.key
        })
        .collect::<Vec<_>>();
    for (index, key) in (0..FENCES).zip(&keys) {
        scene.adapter.domains.death_marks.entry(*key).or_default().fallback = Some(FallbackFenceMark {
            fence: 1,
            chain: 1,
            expires_at: u64::from(wait_of(index)),
        });
    }
    let marks = format!("{:?}", scene.adapter.domains.death_marks);
    for pass in 0..8u32 {
        let expected = (0..FENCES)
            .map(|index| Some(wait_of(index).saturating_sub(pass)).filter(|left| *left > 0))
            .collect::<Vec<_>>();
        let seen = keys
            .iter()
            .map(|key| scene.adapter.successor_backoff(*key))
            .collect::<Vec<_>>();
        assert_eq!(seen, expected, "pass {pass}: exact remainders");
        scene.adapter.tick_fallback_backoff();
        assert_eq!(scene.adapter.domains.fallback_pass, u64::from(pass) + 1);
        assert_eq!(
            format!("{:?}", scene.adapter.domains.death_marks),
            marks,
            "a pass visits and rewrites no retained mark"
        );
    }
}

#[test]
fn fallback_backoff_doubles_in_cooldown_units_and_stays_finite() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES as UNIT;
    let expected = [
        0,
        UNIT,
        2 * UNIT,
        4 * UNIT,
        8 * UNIT,
        16 * UNIT,
        UNIT * UNIT,
        UNIT * UNIT,
    ];
    for (chain, want) in expected.iter().enumerate() {
        assert_eq!(
            fallback_backoff_passes(chain as u32),
            *want,
            "chain {chain}"
        );
    }
    assert_eq!(fallback_backoff_passes(u32::MAX), UNIT * UNIT);
}

#[test]
fn object_journal_seal_time_exit_doom_mints_past_it() {
    // Joint re-entry after a seal-time doom: healthy tracking, a
    // fault void, same-key rebirth with post-void seals, then a
    // seal-time doom grounded in a dead frame (an exit
    // abandonment with corroborated negative evidence). The doom
    // is fresh (past the fence) and the key sealed past the
    // fence, yet a fresh incarnation still mints: the dead key
    // never seals again, births cut at the current frontier, and
    // claims gate conversion, so nothing re-examines the sealed
    // history. The doomed proof keeps refusing.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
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
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.attest();
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene
        .seal_at(&rebirth, 8)
        .expect("same-key rebirth seals past the void");
    assert!(
        scene.adapter.domains.keys[&proof.key].sealed_through > fence,
        "the rebirth seals past the old fence"
    );
    // Seal-time doom: an exit abandonment with corroborated
    // negative evidence, discovered at seal (no void).
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let getattr = function_id("C_GetAttributeValue");
    let outer = begin_bytes(1, 3, getattr, 0);
    scene.ingest(&outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let abandon = abandon_bytes(1, 3, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let doom = scene
        .seal_at(&rebirth, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("doomed key")
            .refused,
        "the seal dooms the key on negative evidence"
    );
    // The dead binding mints past its fresh exit-grounded doom.
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints past a fenced exit-grounded doom"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        scene.adapter.stream.consumed_through,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let third = begin_bytes(1, 4, create, 0);
    scene.ingest(&third);
    scene.ingest(&end_bytes(&third, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    let success = scene
        .seal_at(&rebirth, 8)
        .expect("the incarnation tracks past the doom");
    assert_eq!(success.prefix.settled().len(), 1);
    let stale = scene
        .seal_at(&bootstrap, 8)
        .expect_err("the doomed proof keeps refusing");
    assert_eq!(stale.gap, JournalGap::DomainTainted);
}

#[test]
fn object_journal_void_storm_stays_bounded_and_recovers() {
    // Joint re-entry under a void storm: repeated fault voids,
    // one dooming the tracked key mid-storm, complete inline with
    // no accumulation (no pending rejection, bounded keys, empty
    // claims) and the run recovers afterwards through a fresh
    // incarnation. Incarnations grow with dooms, never with voids.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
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
    let mut epoch = 7u64;
    for round in 0..10 {
        let thread = 10 + round as u64;
        if round == 5 {
            let getattr = function_id("C_GetAttributeValue");
            let outer = begin_bytes(thread, 1, getattr, 0);
            scene.ingest(&outer);
            assert_eq!(
                scene.ingest_ordinary(ordinary_for(&outer, CkRv::SESSION_HANDLE_INVALID.0)),
                JournalDisposition::ReturnObserved
            );
            let abandon = abandon_bytes(thread, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
            assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        } else {
            let staged = begin_bytes(thread, 1, create, 0);
            scene.ingest(&staged);
            scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        }
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            epoch,
            epoch + 1,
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
            .expect_err("storm void voids");
        assert_eq!(failure.gap, JournalGap::FaultChanged);
        epoch += 1;
        assert!(
            scene.adapter.rejections.rejection_active.is_none() && scene.adapter.voids.scoped_recovery.is_none(),
            "void {round} leaves no pending rejection"
        );
    }
    assert!(
        scene.adapter.domains.keys.len() <= 3,
        "keys stay bounded across the storm: {}",
        scene.adapter.domains.keys.len()
    );
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "storm voids leave no queued claims"
    );
    assert!(
        scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("storm key")
            .refused,
        "the mid-storm doom stuck"
    );
    let fence = scene.adapter.stream.consumed_through;
    let reborn = scene.attest_function("C_CreateObject");
    assert_ne!(
        reborn.key, proof.key,
        "re-entry mints a fresh incarnation after the storm"
    );
    let grant = SessionBirthGrant::scripted(
        reborn,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let staged = begin_bytes(7, 1, create, 0);
    scene.ingest(&staged);
    scene.ingest(&end_bytes(&staged, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 80));
    scene
        .seal_at(&rebirth, epoch)
        .expect("the run recovers after the storm");
}

#[test]
fn quarantine_end_establishing_function_set() {
    // Quarantine-end trigger set: creations, Find and attribute
    // reads carry new object proof; uses, destroys, mutations and
    // non-catalog lifecycle never mint.
    for name in [
        "C_CreateObject",
        "C_CopyObject",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_DeriveKey",
        "C_UnwrapKey",
        "C_FindObjects",
        "C_GetAttributeValue",
    ] {
        assert!(
            call_establishes_object_proof(function_id(name)),
            "{name} establishes object proof"
        );
    }
    for name in [
        "C_DestroyObject",
        "C_SignInit",
        "C_Sign",
        "C_GetObjectSize",
        "C_WrapKey",
        "C_SetAttributeValue",
        "C_SetOperationState",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_OpenSession",
        "C_CloseSession",
        "C_FindObjectsInit",
        "C_FindObjectsFinal",
        "C_Login",
    ] {
        assert!(
            !call_establishes_object_proof(function_id(name)),
            "{name} never mints on its own"
        );
    }
}
