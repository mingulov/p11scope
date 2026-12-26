
/// D1: the void-fenced lift refuses an expired taint (its
/// owed record belongs to the sweep); the sweep then
/// records and unblocks. Mirrors the fenced-lift pose.
#[test]
fn object_journal_fenced_lift_refuses_expired_taint() {
    let mut scene = Scene::new(image_default());
    let function = function_id("C_CreateObject");
    *scene.adapter.stream.voided_through.edit() = 5;
    scene.adapter.refuse_pregrant_disposed_raw(
        &mut scene.model,
        &[((COOKIE, EXEC), (1, 1), function)],
        5,
        JournalGap::PregrantNonAdmission,
    );
    assert!(scene.adapter.is_tainted((COOKIE, EXEC)), "taint posed");
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.taint_expired((COOKIE, EXEC)),
        "the taint expired"
    );
    assert!(
        !scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)),
        "the fenced lift refuses an expired taint (D1)"
    );
    assert!(
        scene.adapter.is_tainted((COOKIE, EXEC)),
        "the taint remains for the sweep"
    );
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "still blocked"
    );
    let mut records = Vec::new();
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        if !records.is_empty() {
            break;
        }
    }
    assert_eq!(records.len(), 1, "the sweep records it");
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "the sweep unblocks it"
    );
}

/// An expired taint with void-fenced evidence still blocks at a
/// nonzero fence until the sweep records it: the read predicate
/// must agree with the fenced lift, which refuses expired taints.
/// Sequence: taint with Some(evidence), fence past the evidence,
/// TTL expiry, read before the sweep, sweep records, read again.
#[test]
fn object_journal_expired_void_fenced_taint_still_blocks() {
    let mut scene = Scene::new(image_default());
    let function = function_id("C_CreateObject");
    *scene.adapter.stream.voided_through.edit() = 5;
    scene.adapter.refuse_pregrant_disposed_raw(
        &mut scene.model,
        &[((COOKIE, EXEC), (1, 1), function)],
        5,
        JournalGap::PregrantNonAdmission,
    );
    assert!(scene.adapter.is_tainted((COOKIE, EXEC)), "taint posed");
    assert_eq!(
        scene.adapter.taint_evidence_for_test((COOKIE, EXEC)),
        Some(Some(5)),
        "taint carries void evidence at the fence"
    );
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.taint_expired((COOKIE, EXEC)),
        "the taint expired"
    );
    assert!(
        !scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)),
        "the fenced lift refuses an expired taint"
    );
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 5),
        "an expired taint blocks at a nonzero fence until recorded"
    );
    let mut records = Vec::new();
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        if !records.is_empty() {
            break;
        }
    }
    assert_eq!(records.len(), 1, "the sweep records it");
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 5),
        "the sweep unblocks it"
    );
}

/// Seal-level twin of the expired void-fenced read: a staged
/// batch on an expired, fenced-evidence image refuses with
/// ImageTainted instead of sealing through the clean read.
#[test]
fn object_journal_seal_refuses_expired_void_fenced_taint() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 0);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene
        .adapter
        .note_image_taint_at((COOKIE, EXEC), Some(1), None);
    *scene.adapter.stream.voided_through.edit() = 5;
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.taint_expired((COOKIE, EXEC)),
        "the taint expired"
    );
    let failure = scene
        .seal(&bootstrap)
        .expect_err("an expired taint never seals");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert_eq!(
        scene.adapter.diagnosis.seal_stages.image_tainted, 1,
        "the seal fired the image-taint gate exactly once"
    );
}

/// D1: the quarantine-end lift refuses an expired taint and
/// still lifts an unexpired one (direct contract twins: the
/// lift removes iff blocked, unpending and unexpired).
#[test]
fn object_journal_quarantine_end_lift_refuses_expired_taint() {
    let mut scene = Scene::new(image_default());
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        !scene.adapter.lift_quarantine_ended_taint((COOKIE, EXEC)),
        "the quarantine-end lift refuses an expired taint (D1)"
    );
    assert!(
        scene.adapter.is_tainted((COOKIE, EXEC)),
        "the taint remains for the sweep"
    );
    let mut fresh = Scene::new(image_default());
    fresh
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert!(
        fresh.adapter.lift_quarantine_ended_taint((COOKIE, EXEC)),
        "an unexpired taint still lifts"
    );
    assert!(
        !fresh.adapter.is_tainted((COOKIE, EXEC)),
        "the lift removes it"
    );
}

/// r2-s1: a uses-only binding whose genesis key died can never
/// satisfy the establishing-proof rules, so repeated futile
/// re-offers mint a uses-quorum successor past the dead latest
/// (live immediately; indexes follow) instead of wedging
/// forever. RED pre-fix: no mint path exists (successorless
/// forever).
#[test]
fn object_journal_uses_quorum_mints_past_dead_latest() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("genesis key")
        .refused = true;
    assert!(!scene.adapter.key_is_live(key_a));
    let router = proof.key.router;
    let outcome = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), router, Some(proof.key.caller))
        .expect("quorum mints past the dead latest");
    assert_eq!(outcome.retired, 0, "nothing live retires");
    assert_eq!(outcome.orphaned_claims, 0, "nothing orphans");
    let minted = JournalDomainKey {
        incarnation: key_a.incarnation + 1,
        ..key_a
    };
    assert_eq!(outcome.key, minted, "the expected successor");
    assert!(scene.adapter.key_is_live(minted));
    let base = JournalDomainKey {
        incarnation: 0,
        ..minted
    };
    let (live, latest) = scene.adapter.binding_incarnations(base);
    assert_eq!(live, Some(minted));
    assert_eq!(latest, Some(minted));
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        1,
        "the mint counts"
    );
}

/// Twin (r5-s1): a fallback-fenced live key is unproductive
/// (the doom gate refuses its births), so the quorum mints past
/// it like a dead key instead of wedging behind it.
#[test]
fn object_journal_uses_quorum_mints_past_fenced_doomed_live() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .fence_destroyed_proof(&proof, 7)
        .expect("fallback fence lands");
    assert!(scene.adapter.key_is_live(key_a), "still live-flagged");
    let router = proof.key.router;
    let minted = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), router, Some(proof.key.caller))
        .expect("quorum mints past fenced-doomed live");
    assert_eq!(minted.retired, 1, "the doomed live key retires");
    assert_eq!(minted.orphaned_claims, 0, "no claims filed");
    assert!(
        !scene.adapter.key_is_live(key_a),
        "the doomed key era-ended"
    );
    assert!(scene.adapter.key_is_live(minted.key), "successor live");
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        1,
        "the mint counts"
    );
}

/// Twins (fix2): the quorum mint is gated — a productively
/// live latest, a tainted image, voidless history, genesis (no
/// latest), or a missing caller all refuse with their typed
/// cause, leaving keys, indexes and counts untouched.
#[test]
fn object_journal_uses_quorum_gates_hold() {
    // Healthy live: proof AGAINST the mint — the key survives.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    *scene.adapter.stream.voided_through.edit() = 7;
    let router = proof.key.router;
    let caller = proof.key.caller;
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), router, Some(caller)),
        Err(UsesQuorumRefusal::HealthyLive),
        "live healthy key refuses the mint"
    );
    assert!(
        scene.adapter.key_is_live(proof.key),
        "the healthy key survives"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        0,
        "no mint counted"
    );
    // Tainted: the TTL quarantine goes first.
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("key")
        .refused = true;
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), router, Some(caller)),
        Err(UsesQuorumRefusal::TaintedImage),
        "tainted image refuses the mint"
    );
    // Voidless: pre-void eras never quorum-mint.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let router = proof.key.router;
    let caller = proof.key.caller;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("key")
        .refused = true;
    assert_eq!(*scene.adapter.stream.voided_through, 0);
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), router, Some(caller)),
        Err(UsesQuorumRefusal::Voidless),
        "voidless history refuses the mint"
    );
    // Genesis: no latest key needs no successor.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    *scene.adapter.stream.voided_through.edit() = 7;
    let router = proof.key.router;
    let caller = proof.key.caller;
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((999, 999), router, Some(caller)),
        Err(UsesQuorumRefusal::NoBinding),
        "unknown image refuses the mint"
    );
    // Missing caller: the binding cannot scope.
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), router, None),
        Err(UsesQuorumRefusal::NoBinding),
        "no caller refuses the mint"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        0,
        "refusals never count"
    );
}

/// Fix2 twin (devin F1): a truly doomed key's orphaned calls are
/// counted — the mint retires the fenced-doomed live key and
/// reports every unconsumed claim it orphans for the typed row.
#[test]
fn object_journal_uses_quorum_doomed_orphans_counted() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let create = function_id("C_CreateObject");
    // Two filed, unconverted claims under the live key.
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
        let filed = scene.adapter.attest_key(&admitted).expect("files");
        assert_eq!(filed.key, key_a, "both file under the live key");
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, 2, "two unconverted claims");
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .fence_destroyed_proof(&proof, 7)
        .expect("fallback fence lands");
    let minted = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), proof.key.router, Some(proof.key.caller))
        .expect("quorum mints past fenced-doomed live");
    assert_eq!(minted.retired, 1, "the doomed key retires");
    assert_eq!(minted.orphaned_claims, 2, "both unconverted claims counted");
    assert!(
        !scene.adapter.key_is_live(key_a),
        "the doomed key era-ended"
    );
    assert!(scene.adapter.key_is_live(minted.key), "successor live");
}

/// Fix2 twin (spark F5): two bindings on one router do not cross
/// — the stuck binding's mint lands on its own successor while
/// the healthy sibling's key and claim survive untouched, and
/// the sibling's own re-offer refuses as healthy.
#[test]
fn object_journal_uses_quorum_bindings_do_not_cross() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let key_a = proof_a.key;
    // Sibling binding on the SAME image and router, distinct
    // caller (two bindings, one router). No fixture binds a
    // second caller for one image (exec ambiguity), so the twin
    // poses the sibling key directly — with full index
    // maintenance, exactly as a genuine bind would leave it.
    let key_b = JournalDomainKey {
        caller: key_a.caller.wrapping_add(1),
        ..key_a
    };
    assert_eq!(key_a.router, key_b.router, "one shared router");
    scene
        .adapter
        .domains.keys
        .edit()
        .insert(key_b, JournalDomainState::default());
    scene
        .adapter
        .domains.image_keys
        .edit()
        .entry((COOKIE, EXEC))
        .or_default()
        .push(key_b);
    scene.adapter.domains.note_binding_domain_tag(key_b);
    scene.adapter.domains.binding_latest.insert(
        JournalDomainKey {
            incarnation: 0,
            ..key_b
        },
        key_b,
    );
    assert!(scene.adapter.key_is_live(key_b), "the sibling lives");
    // The sibling files a claim through the real filing path: a
    // staged entry plus its original admission's fingerprint
    // (fingerprints carry no caller, so the claim is shape-honest
    // for the staged entry under either key).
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
    let fingerprint = admitted
        .journal_call_fingerprint()
        .expect("admission carries a fingerprint");
    scene
        .adapter
        .claim_fingerprint(
            key_b,
            false,
            AdmittedJournalClaim {
                admission: admitted.h0_ordinal(),
                return_ns: admitted
                    .journal_return_ns()
                    .expect("fingerprint retained its return"),
                returned: fingerprint,
                rv: admitted.s1_facts().rv,
                filed_pass: 0,
            },
        )
        .expect("the sibling claim files");
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "one sibling claim");
    // A dooms; the mint lands on A alone.
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("genesis key")
        .refused = true;
    let minted = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller))
        .expect("the stuck binding mints");
    assert!(minted.key.same_binding(&key_a), "A's own successor");
    assert!(scene.adapter.key_is_live(key_b), "the sibling lives");
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "the sibling claim kept");
    let base_b = JournalDomainKey {
        incarnation: 0,
        ..key_b
    };
    assert_eq!(
        scene.adapter.binding_incarnations(base_b),
        (Some(key_b), Some(key_b)),
        "the sibling index untouched"
    );
    // The sibling's own re-offer refuses: productively live.
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_b.router, Some(key_b.caller)),
        Err(UsesQuorumRefusal::HealthyLive),
        "the healthy sibling refuses"
    );
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        1,
        "one mint, on the stuck binding"
    );
}

/// Fix2 twin: two domain tags under one (image, router, caller)
/// refuse as ambiguous — the mint never lands on (or retires)
/// the wrong binding.
#[test]
fn object_journal_uses_quorum_ambiguous_binding_refuses() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    // A second domain tag under A's exact (image, router,
    // caller): no production fixture poses this (genuine binds
    // mint fresh callers), so the twin poses the keys directly.
    let key_b = JournalDomainKey {
        domain_tag: key_a.domain_tag.wrapping_add(1),
        ..key_a
    };
    assert_ne!(key_a.domain_tag, key_b.domain_tag);
    scene
        .adapter
        .domains.keys
        .edit()
        .insert(key_b, JournalDomainState::default());
    scene
        .adapter
        .domains.image_keys
        .edit()
        .entry((COOKIE, EXEC))
        .or_default()
        .push(key_b);
    scene.adapter.domains.note_binding_domain_tag(key_b);
    scene.adapter.domains.binding_latest.insert(
        JournalDomainKey {
            incarnation: 0,
            ..key_b
        },
        key_b,
    );
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("genesis key")
        .refused = true;
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller)),
        Err(UsesQuorumRefusal::AmbiguousBinding),
        "ambiguous bindings refuse, even past a dead latest"
    );
    assert_eq!(scene.adapter.domains.keys.len(), 2, "nothing inserted");
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        0,
        "nothing minted"
    );
    assert!(
        !scene
            .adapter
            .domains.keys
            .get(&key_a)
            .expect("doomed key")
            .era_ended,
        "nothing retired"
    );
    assert!(scene.adapter.key_is_live(key_b), "the other lives");
}

/// Fix2 killing test (devin F2): the quorum mint enforces the
/// same domain-key budget as attestation — a full table refuses
/// with KeysExhausted instead of inserting past the ceiling.
#[test]
fn object_journal_uses_quorum_budget_refuses() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 1,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    let key_a = proof.key;
    assert_eq!(scene.adapter.domains.keys.len(), 1, "the budget holds one key");
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("genesis key")
        .refused = true;
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller)),
        Err(UsesQuorumRefusal::KeysExhausted),
        "a full budget refuses the mint"
    );
    assert_eq!(scene.adapter.domains.keys.len(), 1, "nothing inserted past it");
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        0,
        "nothing minted"
    );
}

/// Fix2 killing test (devin F2): at most one quorum successor per
/// binding per void era — while our own mint is still the live
/// latest of its era (even fenced-doomed), another mint refuses;
/// a new void era re-arms.
#[test]
fn object_journal_uses_quorum_one_per_era() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key_a)
        .expect("genesis key")
        .refused = true;
    let first = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller))
        .expect("the stuck binding mints");
    assert_eq!(first.key.incarnation, 1, "first successor");
    // The successor fence-doomed in the SAME era: still no
    // second mint — the prior one is not proven dead.
    let era = scene.adapter.domains.keys.get(&first.key).expect("minted").era;
    let proof_minted = JournalDomainProof {
        key: first.key,
        era,
    };
    scene
        .adapter
        .fence_destroyed_proof(&proof_minted, 7)
        .expect("fence lands on the successor");
    assert!(
        scene.adapter.key_is_live(first.key),
        "doomed but live-flagged"
    );
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller)),
        Err(UsesQuorumRefusal::AlreadyMinted),
        "one successor per binding per era"
    );
    assert_eq!(scene.adapter.domains.keys.len(), 2, "no churn");
    // A new void era re-arms the mint past the doomed prior.
    *scene.adapter.stream.voided_through.edit() = 9;
    let second = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller))
        .expect("a new era re-arms");
    assert_eq!(second.key.incarnation, 2, "second successor");
    assert_eq!(second.retired, 1, "the doomed prior retires");
    assert_eq!(
        scene.adapter.joint_reentry_counts().uses_quorums,
        2,
        "one mint per era"
    );
}

/// Fix3 B2: the tag index resolves unique triples, refuses
/// ambiguous ones, and never heals — ambiguity sticks because
/// the history it summarizes never shrinks.
#[test]
fn object_journal_binding_tag_index_unique_ambiguous_sticks() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    let triple = ((COOKIE, EXEC), key_a.router, key_a.caller);
    assert_eq!(
        scene.adapter.domains.binding_domain_tags.get(&triple).copied(),
        Some(DomainTagResolution::Unique(key_a.domain_tag)),
        "attestation records the triple"
    );
    // A successor incarnation under the same triple and tag
    // keeps the resolution unique.
    let key_a2 = JournalDomainKey {
        incarnation: 1,
        ..key_a
    };
    scene.adapter.domains.note_binding_domain_tag(key_a2);
    assert_eq!(
        scene.adapter.domains.binding_domain_tags.get(&triple).copied(),
        Some(DomainTagResolution::Unique(key_a.domain_tag)),
        "same tag stays unique"
    );
    // A second tag under the exact triple turns ambiguous.
    let key_b = JournalDomainKey {
        domain_tag: key_a.domain_tag.wrapping_add(1),
        ..key_a
    };
    scene.adapter.domains.note_binding_domain_tag(key_b);
    assert_eq!(
        scene.adapter.domains.binding_domain_tags.get(&triple).copied(),
        Some(DomainTagResolution::Ambiguous),
        "two tags refuse"
    );
    // Another same-tag note never heals it.
    scene.adapter.domains.note_binding_domain_tag(key_a2);
    assert_eq!(
        scene.adapter.domains.binding_domain_tags.get(&triple).copied(),
        Some(DomainTagResolution::Ambiguous),
        "ambiguity sticks"
    );
    // A foreign triple resolves nothing.
    assert_eq!(
        scene
            .adapter
            .domains.binding_domain_tags
            .get(&((9, 9), key_a.router, key_a.caller))
            .copied(),
        None,
        "unknown triples stay unknown"
    );
}

/// Fix3 B2: the mint indexes hold under volume — 300 bindings
/// on one image resolve per-triple, 201 claims count exactly,
/// and the differential oracles check both against full scans.
#[test]
fn object_journal_uses_quorum_indexes_hold_under_volume() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let key_a = proof.key;
    // 300 sibling bindings on the same image and router (the
    // bindings twin's direct pose, at volume).
    for n in 1..300u32 {
        let key = JournalDomainKey {
            caller: key_a.caller.wrapping_add(n),
            ..key_a
        };
        scene
            .adapter
            .domains.keys
            .edit()
            .insert(key, JournalDomainState::default());
        scene
            .adapter
            .domains.image_keys
            .edit()
            .entry((COOKIE, EXEC))
            .or_default()
            .push(key);
        scene.adapter.domains.note_binding_domain_tag(key);
        scene.adapter.domains.binding_latest.insert(
            JournalDomainKey {
                incarnation: 0,
                ..key
            },
            key,
        );
    }
    // One real claim as the clone template.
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
    let filed = scene.adapter.attest_key(&admitted).expect("files");
    assert_eq!(filed.key, key_a, "the template files under key A");
    let template = scene
        .adapter
        .claim_store.claims
        .values()
        .flat_map(|claimants| claimants.values())
        .flat_map(|mine| mine.iter())
        .next()
        .copied()
        .expect("one filed claim");
    // 200 more claims under key A across scripted identities.
    for n in 0..200u64 {
        let identity = CallIdentity::scripted_for_test(1_000_000 + n);
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(AdmittedJournalClaim {
                admission: 5000 + n,
                ..template
            });
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, 201, "201 staged claims");
    scene.adapter.check_claims_by_key();
    // Fence-doom key A, then mint: resolution finds A's tag
    // among 300 bindings, and all 201 orphans count.
    *scene.adapter.stream.voided_through.edit() = 7;
    scene
        .adapter
        .fence_destroyed_proof(&proof, 7)
        .expect("fence lands");
    let minted = scene
        .adapter
        .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller))
        .expect("quorum mints past fenced-doomed live");
    assert_eq!(minted.retired, 1, "only the doomed key retires");
    assert_eq!(minted.orphaned_claims, 201, "every orphan counts");
    assert!(
        !scene.adapter.key_is_live(key_a),
        "the doomed key era-ended"
    );
    // Sibling bindings keep theirs: one still resolves and its
    // productively live key refuses the mint as healthy.
    let sibling_caller = key_a.caller.wrapping_add(7);
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(sibling_caller)),
        Err(UsesQuorumRefusal::HealthyLive),
        "a live sibling resolves and refuses healthy"
    );
}
