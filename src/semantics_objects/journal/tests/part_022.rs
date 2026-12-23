
#[test]
fn object_journal_fallback_successor_without_progress_backs_off_then_recovers() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    let fence = scene.adapter.stream.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("first close");
    let first = scene.attest_function("C_CreateObject");
    assert_eq!(first.key.incarnation, proof.key.incarnation + 1);
    // The successor dies at once without a validated birth: its
    // first seal dooms it (dead-frame grounding), then its own
    // proof-destroying close fences it.
    doom_unsealed_successor(&mut scene, first, fence, 20);
    let fence2 = scene.adapter.stream.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&first, fence2)
        .expect("the successor's close");
    assert_eq!(
        decision,
        FallbackFenceDecision {
            fence: fence2,
            chain: 1,
            backoff_passes: RESEED_COOLDOWN_PASSES,
            successor_allowed: true,
            straddlers: 0,
            straddlers_at_least: false,
        },
        "no progress: the next successor waits one cooldown unit"
    );
    for pass in 0..RESEED_COOLDOWN_PASSES {
        assert_eq!(
            scene.adapter.successor_backoff_for(&first),
            Some(RESEED_COOLDOWN_PASSES - pass)
        );
        // Resolution only (no claim filed): the binding still
        // names the dead successor.
        let admitted = scene
            .fixture
            .admit_session_function(SESSION, "C_CreateObject");
        assert_eq!(
            scene
                .adapter
                .bind_admitted_key(&admitted)
                .expect("binds")
                .key,
            first.key,
            "no mint while the backoff stands (pass {pass})"
        );
        scene.adapter.tick_fallback_backoff();
    }
    assert_eq!(scene.adapter.successor_backoff_for(&first), None);
    let second = scene.attest_function("C_CreateObject");
    assert_eq!(
        second.key.incarnation,
        first.key.incarnation + 1,
        "the backoff ends: recoverable, never a permanent stop"
    );
    // A second unproductive successor doubles the wait.
    doom_unsealed_successor(&mut scene, second, fence2, 21);
    let fence3 = scene.adapter.stream.consumed_through;
    let doubled = scene
        .adapter
        .fence_destroyed_proof(&second, fence3)
        .expect("second unproductive close");
    assert_eq!(
        (doubled.chain, doubled.backoff_passes),
        (2, 2 * RESEED_COOLDOWN_PASSES)
    );
    // The wait counts from this close, not from the pass clock's
    // origin: a close after 20 served passes still waits its full
    // 40, and stands until the last of them.
    assert_eq!(
        scene.adapter.successor_backoff_for(&second),
        Some(2 * RESEED_COOLDOWN_PASSES)
    );
    for _ in 1..doubled.backoff_passes {
        scene.adapter.tick_fallback_backoff();
    }
    assert_eq!(scene.adapter.successor_backoff_for(&second), Some(1));
    scene.adapter.tick_fallback_backoff();
    assert_eq!(scene.adapter.successor_backoff_for(&second), None);
    let third = scene.attest_function("C_CreateObject");
    assert_eq!(third.key.incarnation, second.key.incarnation + 1);
    // Progress resets the chain: the third successor validates a
    // birth (one seal succeeds), so its own death mints at once.
    let grant = SessionBirthGrant::scripted(
        third,
        BirthKind::AbsenceAppearance,
        fence3,
        scene.closure_generation(),
    );
    let rebirth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("third birth");
    let create = function_id("C_CreateObject");
    let call = begin_bytes(1, 9, create, 0);
    scene.ingest(&call);
    scene.ingest(&end_bytes(&call, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 90));
    scene.seal(&rebirth).expect("validated birth");
    assert!(scene.adapter.domains.keys[&third.key].sealed_through > 0);
    doom_sealed_key(&mut scene, &rebirth, 22);
    let reset = scene
        .adapter
        .fence_destroyed_proof(&third, scene.adapter.stream.consumed_through)
        .expect("productive successor's close");
    assert_eq!(
        (reset.chain, reset.backoff_passes),
        (0, 0),
        "progress resets"
    );
    let fourth = scene.attest_function("C_CreateObject");
    assert_eq!(fourth.key.incarnation, third.key.incarnation + 1);
}

/// v080 joint-wedge (b): a chain-1 fence on a LIVE key (the
/// production S1-only death records no refused/tainted/ended mark)
/// with a served 20-pass backoff must end the halt on the next
/// establishing proof: quarantine-end mints past the fenced live
/// key and the binding resumes. Production shape (diag-b1): fence
/// chain=0, then chain-1/backoff=20, then 91 s of silence although
/// the backoff is finite — uses-only traffic kept the doom named,
/// but no establishing call could ever mint, so attribution never
/// resumed. The backoff twin above pins Death recovery after
/// dead-frame doom; this cell pins quarantine-end recovery after
/// a live-frame fence. RED before the fix: the establishing bind
/// named the dead successor instead of minting.
#[test]
fn object_journal_fenced_live_key_mints_quarantine_end_after_served_backoff() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES;
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SCOPE_LOST,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    use pkcs11_types::CkRv;

    // Prelude: a real void (fault audit) dooms the tracked key
    // capable and fences history, exactly as in the capable-doom
    // quarantine-end cell.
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
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_SCOPE_LOST, (COOKIE, EXEC));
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
    assert!(
        scene.adapter.voided_through_for_test() > 0,
        "the prelude voids"
    );
    let fence0 = scene.adapter.stream.consumed_through;
    // Post-void establishing proof mints K1 (quarantine-end over the
    // capable doom); K1 births and seals (progress).
    let v1 = begin_bytes(1, 3, create, 0);
    scene.ingest(&v1);
    scene.ingest(&end_bytes(&v1, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let (cut1, event1) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence0 && entry.function == create)
            .expect("post-void staged creation");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted1 = scene.fixture.admit_original_event("C_CreateObject", event1);
    let k1 = scene
        .adapter
        .attest_key(&admitted1)
        .expect("post-void proof mints");
    assert_eq!(k1.key.incarnation, 1);
    scene.paired_admissions.insert(cut1, admitted1.h0_ordinal());
    let grant1 = SessionBirthGrant::scripted(
        k1,
        BirthKind::AbsenceAppearance,
        fence0,
        scene.closure_generation(),
    );
    let rebirth1 =
        BootstrapReceipt::attest(&scene.adapter, &grant1).expect("fence absence attests");
    scene
        .seal_at(&rebirth1, 8)
        .expect("the incarnation tracks past the void");
    assert!(
        scene.adapter.domains.keys[&k1.key].sealed_through > 0,
        "K1 seals: progress"
    );
    // K1 dies recorded dead-frame (tab-churn EXEC_EXIT); its close
    // is chain-0 and K2 mints at once via Death. The doom seals
    // explicitly (seal_at), like the post-void sibling cell: the
    // plain seal reports the void itself as a fault change.
    scene.attest_session_function(SESSION, "C_GetAttributeValue");
    let doom_getattr = function_id("C_GetAttributeValue");
    let doom_outer = begin_bytes(20, 1, doom_getattr, 0);
    scene.ingest(&doom_outer);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&doom_outer, CkRv::SESSION_HANDLE_INVALID.0)),
        JournalDisposition::ReturnObserved
    );
    let doom_abandon = abandon_bytes(20, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
    assert_eq!(
        scene.ingest(&doom_abandon),
        JournalDisposition::AbandonStaged
    );
    let doom = scene
        .seal_at(&rebirth1, 8)
        .expect_err("seal-time doom refuses");
    assert_eq!(doom.gap, JournalGap::DomainTainted);
    assert!(
        scene.adapter.domains.keys[&k1.key].refused,
        "the doom records dead-frame grounding"
    );
    let fence1 = scene.adapter.stream.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&k1, fence1)
        .expect("chain-0 close");
    let k2 = scene.attest_function("C_CreateObject");
    assert_eq!(k2.key.incarnation, 2);
    // K2 never seals (no validated birth): its own
    // proof-destroying close fences it LIVE — the production
    // S1-only death records no mark — with chain 1 and one
    // cooldown unit of backoff.
    assert!(
        scene.adapter.key_is_live(k2.key),
        "the successor is live-flagged: its S1-only death records nothing"
    );
    let fence2 = scene.adapter.stream.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&k2, fence2)
        .expect("the successor's close");
    assert_eq!(
        (decision.chain, decision.backoff_passes),
        (1, RESEED_COOLDOWN_PASSES),
        "no progress: the next successor waits one cooldown unit"
    );
    assert!(
        scene.adapter.key_is_live(k2.key),
        "the close retires no live key"
    );
    // Serve the backoff. Uses alone never mint (the named
    // doom-wait at the birth layer); the binding still names the
    // dead successor.
    for _ in 0..RESEED_COOLDOWN_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    assert_eq!(
        scene.adapter.successor_backoff_for(&k2),
        None,
        "the backoff ends"
    );
    // A synthetic use binds live without consulting staged proof.
    let use_admitted = scene
        .fixture
        .admit_session_function(SESSION, "C_DestroyObject");
    assert_eq!(
        scene
            .adapter
            .bind_admitted_key(&use_admitted)
            .expect("binds")
            .key,
        k2.key,
        "uses alone never mint: the doom-wait persists, named at birth"
    );
    // The next establishing call (per-visit Derive/Create in
    // production) carries post-fence proof: ingest it completed
    // above the fence and admit it from its staged event.
    let v3 = begin_bytes(1, 4, create, 0);
    scene.ingest(&v3);
    scene.ingest(&end_bytes(&v3, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let (cut3, event3) = {
        let staged = scene
            .adapter
            .staged.open
            .values()
            .find(|entry| entry.begin_ordinal > fence2 && entry.function == create)
            .expect("post-fence staged creation");
        (
            staged.begin_ordinal,
            staged.end.expect("staged END").end.payload_base().event,
        )
    };
    let admitted3 = scene.fixture.admit_original_event("C_CreateObject", event3);
    let k3 = scene
        .adapter
        .attest_key(&admitted3)
        .expect("new proof mints past the fenced live key");
    assert_eq!(
        k3.key.incarnation, 3,
        "the served halt resumes: establishing proof mints a fresh incarnation"
    );
    scene.paired_admissions.insert(cut3, admitted3.h0_ordinal());
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        2,
        "two quarantines ended on new proof"
    );
    assert!(
        !scene.adapter.key_is_live(k2.key),
        "the mint retires the fenced predecessor"
    );
    let grant3 = SessionBirthGrant::scripted(
        k3,
        BirthKind::AbsenceAppearance,
        fence2,
        scene.closure_generation(),
    );
    let rebirth3 =
        BootstrapReceipt::attest(&scene.adapter, &grant3).expect("fence absence attests");
    let success = scene
        .seal_at(&rebirth3, 8)
        .expect("the incarnation tracks past the fence");
    assert_eq!(success.prefix.settled().len(), 1);
    assert_eq!(success.prefix.domain(), k3.domain());
}

/// v080 joint-wedge (b) twin: the same fenced-live chain with its
/// backoff STANDING refuses to mint even on establishing proof —
/// the wait paces unproductive successors (the doom names it at
/// birth), and no quarantine-end applies early (the predecessor
/// stays live, never prematurely retired). Guards the served
/// check the resume cell relies on.
#[test]
fn object_journal_fenced_live_key_holds_while_backoff_stands() {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // Chain-0 close on a dead frame, Death mint, then a chain-1
    // close fencing the successor live (never sealed, no marks).
    let (mut scene, proof, _) = fallback_fence_doomed_scene();
    let fence = scene.adapter.stream.consumed_through;
    scene
        .adapter
        .fence_destroyed_proof(&proof, fence)
        .expect("first close");
    let first = scene.attest_function("C_CreateObject");
    assert_eq!(first.key.incarnation, proof.key.incarnation + 1);
    assert!(scene.adapter.key_is_live(first.key));
    let fence2 = scene.adapter.stream.consumed_through;
    let decision = scene
        .adapter
        .fence_destroyed_proof(&first, fence2)
        .expect("the successor's close");
    assert_eq!(
        (decision.chain, decision.backoff_passes),
        (1, RESEED_COOLDOWN_PASSES)
    );
    // Production prelude had early voids (direct cut, mirroring
    // the taint cells); serve nothing: the backoff stands.
    *scene.adapter.stream.voided_through.edit() = fence2;
    assert_eq!(
        scene.adapter.successor_backoff_for(&first),
        Some(RESEED_COOLDOWN_PASSES),
        "the backoff stands"
    );
    // The next establishing call carries post-fence proof, but
    // the standing wait withholds the mint anyway.
    let create = function_id("C_CreateObject");
    let second = begin_bytes(1, 3, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let staged_event = scene
        .adapter
        .staged.open
        .values()
        .find(|entry| entry.begin_ordinal > fence2 && entry.function == create)
        .expect("post-fence staged creation")
        .end
        .expect("staged END")
        .end
        .payload_base()
        .event;
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let bound = scene.adapter.attest_key(&admitted).expect("binds");
    assert_eq!(bound.key, first.key, "no mint while the backoff stands");
    assert!(
        scene.adapter.key_is_live(first.key),
        "no quarantine applies early: the predecessor stays live"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().quarantine_ends,
        0,
        "no quarantine ended"
    );
}

/// r17 f3/s2/s3: a re-mint re-admits the same physical call (same
/// identity, new admission) while the old key's claim is
/// unconsumed; filing the second claim taints ClaimAmbiguity
/// (permanent, void-resistant) and every later birth refuses
/// ImageTainted final with oracle-invisible coalesced repeats:
/// eternal silence. A dead key's claim is garbage (its seals
/// refuse anyway): filing transfers it instead of tainting.
#[test]
fn object_journal_remint_transfers_dead_key_claim_without_taint() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let key_a = proof_a.key;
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
    let a1 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    let p1 = scene.adapter.attest_key(&a1).expect("first attests");
    assert_eq!(p1.key, key_a);
    // The old key dies with its claim unconsumed (fence disposed
    // empty / S1-parked, never converted, never pruned: no pressure).
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("old key")
        .refused = true;
    assert!(!scene.adapter.key_is_live(key_a));
    // A live successor exists (posed state the QE path mints; the
    // transfer rule reads key state, not history).
    let key_b = JournalDomainKey {
        incarnation: key_a.incarnation + 1,
        ..key_a
    };
    scene
        .adapter
        .domains.keys
        .edit()
        .insert(key_b, JournalDomainState::default());
    scene
        .adapter
        .domains.image_keys
        .edit()
        .entry((key_b.cookie, key_b.exec))
        .or_default()
        .push(key_b);
    scene.adapter.domains.note_binding_domain_tag(key_b);
    let base = JournalDomainKey {
        incarnation: 0,
        ..key_b
    };
    let latest = scene.adapter.domains.binding_latest.entry(base).or_insert(key_b);
    if key_b.incarnation >= latest.incarnation {
        *latest = key_b;
    }
    assert!(scene.adapter.key_is_live(key_b));
    // The re-mint re-admits the same physical call: same identity,
    // new admission. The dead key's claim transfers; nothing taints.
    let a2 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    assert_ne!(a1.h0_ordinal(), a2.h0_ordinal(), "a re-mint re-admits");
    let p2 = scene.adapter.attest_key(&a2).expect("re-mint attests");
    assert_eq!(p2.key, key_b, "the re-mint binds the live successor");
    assert!(
        !scene.adapter.is_tainted((key_b.cookie, key_b.exec)),
        "transfer, not taint"
    );
    // Fresh identities still attest afterwards: the lane resumes
    // instead of wedging on ImageTainted.
    let fresh = begin_bytes(2, 1, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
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
    let a3 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_fresh);
    scene
        .adapter
        .attest_key(&a3)
        .expect("fresh identities resume");
}

/// Twin: same-key double-ingest genuinely taints (two
/// admissions, one identity, one live key: no ordering selects,
/// pinned by the identical-begins cells). Only dead-old
/// collisions transfer; same-key re-filings keep tainting, and
/// the TTL quarantine (not the filing rule) bounds them.
#[test]
fn object_journal_same_key_double_ingest_still_taints() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let key_a = proof_a.key;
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
    let a1 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&a1).expect("first attests");
    assert!(scene.adapter.key_is_live(key_a), "only key stays live");
    let a2 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    assert_ne!(a1.h0_ordinal(), a2.h0_ordinal(), "a re-mint re-admits");
    let p2 = scene.adapter.attest_key(&a2).expect("re-mint attests");
    assert_eq!(p2.key, key_a, "no successor: same key rebinds");
    assert!(
        scene.adapter.is_tainted((key_a.cookie, key_a.exec)),
        "genuine same-key double-ingest still taints"
    );
}

/// r17 f3/s2/s3 + jw3: a taint (claim-ambiguity or physical
/// storm) blocks its image eternally (permanent, void-resistant;
/// voidless runs never lift): every pass refuses final with
/// oracle-invisible coalesced repeats. Taints expire after a
/// bounded pass quarantine: expiry drops the taint, prunes the
/// tainted era's unconsumed claims (named count), and fresh
/// identities attest again (resume).
#[test]
fn object_journal_taint_expires_after_pass_quarantine() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key = proof.key;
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
    let a1 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&a1).expect("first attests");
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "tainted images block"
    );
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    let expired = scene.adapter.sweep_expired_taints(&mut sweep_budget);
    assert_eq!(expired.len(), 1, "one taint expires");
    assert_eq!(expired[0].pruned_claims, 1, "tainted-era claim pruned");
    assert_eq!(expired[0].cause, Some(TaintCause::ClaimAmbiguity));
    assert!(
        !scene
            .adapter
            .image_taint_blocks((COOKIE, EXEC), *scene.adapter.stream.voided_through),
        "expiry unblocks without any void"
    );
    assert!(scene.adapter.key_is_live(key), "the key resumes live");
    let fresh = begin_bytes(2, 1, create, 0);
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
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
    let a2 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_fresh);
    scene
        .adapter
        .attest_key(&a2)
        .expect("fresh identities resume");
}

/// Fix2 (devin F3), D1 lifecycle: production phase order is
/// Claiming BEFORE Births, and an expired taint stays blocked
/// until the Births-phase sweep drains and records it — so the
/// first post-expiry Claiming phase REFUSES fresh filings
/// (taint-blocked; the absence is noted, never a promotion).
/// The sweep prunes only the tainted-era claim; after the
/// record lands the image unblocks, the fresh call files,
/// survives and converts, and the key stays clean (no
/// surprise re-taint). RED pre-fix2: the sweep deleted fresh
/// claims too, and conversion re-tainted.
#[test]
fn object_journal_expiry_sweep_keeps_post_expiry_claim() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key = proof.key;
    let create = function_id("C_CreateObject");
    // Tainted-era call: filed, then quarantined.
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
    let a1 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&a1).expect("first attests");
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // D1: quarantine served, but reads stay blocked until the
    // sweep drains and records.
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "expired taint stays blocked pre-sweep (D1)"
    );
    // Production order: the first post-expiry Claiming phase
    // files nothing — the blocked image refuses the fresh
    // begin (absence-noted) and the fresh attest (tainted).
    let fresh = begin_bytes(2, 1, create, 0);
    assert_eq!(
        scene.ingest(&fresh),
        JournalDisposition::Refused,
        "blocked image refuses the fresh begin"
    );
    assert_eq!(
        scene.adapter.attest_key(&a1),
        Err(AttestationRefusal::ImageTainted),
        "blocked image refuses the fresh attest"
    );
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    let expired = scene.adapter.sweep_expired_taints(&mut sweep_budget);
    assert_eq!(expired.len(), 1, "one taint expires");
    assert_eq!(
        expired[0].pruned_claims, 1,
        "only the tainted-era claim prunes"
    );
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "nothing fresh filed pre-sweep"
    );
    assert!(
        !scene.adapter.is_tainted((COOKIE, EXEC)),
        "the sweep unblocked the image"
    );
    assert!(scene.adapter.key_is_live(key), "the key resumes live");
    // After the record lands, the fresh call files, survives
    // and converts on the same live key.
    scene.ingest(&fresh);
    scene.ingest(&end_bytes(&fresh, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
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
    let a2 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_fresh);
    let proof2 = scene
        .adapter
        .attest_key(&a2)
        .expect("fresh files post-sweep");
    assert_eq!(proof2.key, key, "same live key rebinds");
    // The survivor converts: seal attributes the fresh call. The
    // initial attest queued a phantom paired input; the staged
    // entries already carry their manual claims, so drain the
    // phantom (else the seal pairs it onto the fresh entry and
    // double-claims).
    scene.pending_claims.clear();
    let bootstrap = scene.bootstrap(proof2, 0);
    scene.seal(&bootstrap).expect("fresh converts");
    // Conversion consumed the survivor's claim and retired its
    // staging (a refused burn would park it in `refused` instead).
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the fresh claim converted away"
    );
    assert!(
        scene.adapter.staged.open.is_empty(),
        "conversion retired the fresh staging"
    );
    assert!(scene.adapter.staged.refused.is_empty(), "nothing refused-burned");
    assert!(
        !scene.adapter.is_tainted((COOKIE, EXEC)),
        "still clean after conversion"
    );
}

/// Fix2 twin (spark F3): an unnamed restamp (promotion to
/// unknown effects) drops the stored cause, so the expiry row
/// reads honest `unknown` instead of a stale earlier label.
#[test]
fn object_journal_promotion_restamp_drops_stored_cause() {
    let mut scene = Scene::new(image_default());
    scene.attest();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    scene.adapter.promote_image_taint((COOKIE, EXEC));
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    let expired = scene.adapter.sweep_expired_taints(&mut sweep_budget);
    assert_eq!(expired.len(), 1, "one taint expires");
    assert_eq!(
        expired[0].cause, None,
        "promotion left no stale cause behind"
    );
}

/// Twin: a genuinely pre-expiry claim (filed while the image was
/// still quarantined — here, filed before the taint) still prunes
/// at expiry with its named count.
#[test]
fn object_journal_expiry_sweep_prunes_pre_expiry_claim() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    scene.attest();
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
    let a1 = scene
        .fixture
        .admit_original_event("C_CreateObject", staged_event);
    scene.adapter.attest_key(&a1).expect("first attests");
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    let expired = scene.adapter.sweep_expired_taints(&mut sweep_budget);
    assert_eq!(expired.len(), 1, "one taint expires");
    assert_eq!(
        expired[0].pruned_claims, 1,
        "the pre-expiry claim prunes, counted"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "nothing survives");
}

/// Twin: a fresh contradiction during quarantine refreshes it
/// (re-taint restamps): continuous corruption never expires into
/// attribution. 15 passes + re-taint + 15 passes still blocks;
/// one more pass expires.
#[test]
fn object_journal_taint_retaint_refreshes_quarantine() {
    let mut scene = Scene::new(image_default());
    scene.attest();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    for _ in 0..TAINT_TTL_PASSES - 1 {
        scene.adapter.tick_fallback_backoff();
    }
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    for _ in 0..TAINT_TTL_PASSES - 1 {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "refreshed quarantine still blocks"
    );
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    assert!(
        scene
            .adapter
            .sweep_expired_taints(&mut sweep_budget)
            .is_empty()
    );
    scene.adapter.tick_fallback_backoff();
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    assert_eq!(
        scene.adapter.sweep_expired_taints(&mut sweep_budget).len(),
        1
    );
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "quarantine expires after refresh + TTL"
    );
}
