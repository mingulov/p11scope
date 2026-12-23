
/// Twin (JK-19b): shed-only taints never expire — shed ⟺
/// unrouted, so nothing routable would resume; timely binding
/// still lifts via the shed grace (pinned by the refused-binding
/// fanout cells). Only non-shed taints quarantine.
#[test]
fn object_journal_shed_only_taint_never_expires() {
    let mut scene = Scene::new(image_default());
    scene.attest();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::OtherCallerRefused);
    assert!(scene.adapter.taint.shed_only_taints.contains(&(COOKIE, EXEC)));
    for _ in 0..TAINT_TTL_PASSES + 4 {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "shed-only taint still blocks past TTL"
    );
    let mut sweep_budget = SCOPED_RECOVERY_SLICE;
    assert!(
        scene
            .adapter
            .sweep_expired_taints(&mut sweep_budget)
            .is_empty()
    );
}

/// A scripted claim for sweep volume poses: only `filed_pass`
/// (the epoch under test) matters; the fingerprint carries no
/// wire meaning. The prune keys off the identity image, which
/// the tests set to the tainted image.
fn scripted_sweep_claim(
    admission: u64,
    filed_pass: u64,
    image: (u64, u64),
) -> AdmittedJournalClaim {
    AdmittedJournalClaim {
        admission,
        return_ns: 0,
        filed_pass,
        returned: CallFingerprint {
            image,
            function: 0,
            pid_tgid: 0,
            entry_ns: 0,
            slot: 0,
            session: 0,
            mechanism: 0,
            capture: 0,
            slot_id: 0,
            flags: 0,
            user_type: 0,
        },
        rv: 0,
    }
}

/// Expiry discovery pops only due rows of the expiry index: 200
/// live quarantines cost nothing on every pass before they
/// expire (no re-examination), and once due they pop one unit
/// each in 64-unit slices, alternating with the finalizing
/// slices (one unit per record): 64+64+64+64+64+64+16 units and
/// 0+64+0+64+0+64+8 records over 7 slices, then nothing.
#[test]
fn object_journal_sweep_slice_bounds_discovery_and_resumes() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 512,
        },
    );
    for n in 0..200u64 {
        scene.adapter.taint_image_for_test((10_000 + n, 10_000 + n));
    }
    assert_eq!(
        scene.adapter.taint.tainted_images.len(),
        200,
        "200 tracked taints"
    );
    for pass in 0..TAINT_TTL_PASSES {
        let mut budget = SCOPED_RECOVERY_SLICE;
        assert!(scene.adapter.sweep_expired_taints(&mut budget).is_empty());
        assert_eq!(
            budget, SCOPED_RECOVERY_SLICE,
            "pass {pass}: live quarantines cost nothing"
        );
        scene.adapter.tick_fallback_backoff();
    }
    let mut slices = Vec::new();
    for _ in 0..8 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        let records = scene.adapter.sweep_expired_taints(&mut budget).len();
        slices.push((SCOPED_RECOVERY_SLICE - budget, records));
        scene.adapter.check_taint_expiry_index();
    }
    assert_eq!(
        slices,
        vec![
            (64, 0),
            (64, 64),
            (64, 0),
            (64, 64),
            (64, 0),
            (64, 64),
            (16, 8),
            (0, 0)
        ],
        "due rows pop in 64-unit slices, each batch finalizing on the next"
    );
    assert!(
        scene.adapter.taint.tainted_images.is_empty(),
        "every expiry recorded"
    );
}

/// Fix3 B2: one claim-store cycle prunes across slices with
/// exact units — 1 discovery + 330 prune + 4 mid-identity
/// re-pays + 1 finalization = 336 units over 6 slices. Only
/// tainted-era claims prune; fresh ones survive; the image
/// stays blocked until the record lands.
#[test]
fn object_journal_sweep_slice_prunes_across_passes_with_exact_units() {
    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    for n in 0..100u64 {
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(2_000_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(100 + n, 0, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    for n in 0..10u64 {
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(3_000_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(10_000 + n, 20, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    scene.adapter.check_claims_by_key();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // Slice one drains partially: the image stays blocked and
    // the mint refuses past the taint gate, not beyond it.
    let mut budget = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut budget).is_empty());
    assert_eq!(budget, 0, "the first slice spends all 64");
    assert!(
        scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "a draining image stays blocked"
    );
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller)),
        Err(UsesQuorumRefusal::TaintedImage),
        "the mint refuses at the taint gate mid-drain"
    );
    // Five more slices complete the 331-unit drain.
    let mut records = Vec::new();
    let mut budgets = vec![0usize];
    for _ in 0..5 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        budgets.push(budget);
    }
    assert_eq!(records.len(), 1, "one expiry record");
    assert_eq!(
        records[0].pruned_claims, 100,
        "only tainted-era claims prune"
    );
    // 331 leaf units plus 4 mid-identity re-pays plus 1
    // finalization = 336 units over 6 slices; the last
    // spends exactly 16.
    assert_eq!(
        budgets,
        [0, 0, 0, 0, 0, 64 - 16],
        "exact units: {budgets:?}"
    );
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "the drained image unblocks"
    );
    // Past the drain the mint reaches the void gate, not the
    // taint gate (gate order: taint, void, proof — the scene
    // never voids, so Voidless, never TaintedImage, proves the
    // block lifted).
    assert_eq!(
        scene
            .adapter
            .mint_uses_successor((COOKIE, EXEC), key_a.router, Some(key_a.caller)),
        Err(UsesQuorumRefusal::Voidless),
        "past the drain the mint passes the taint gate"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 10, "fresh claims survive");
    assert_eq!(
        scene.adapter.claim_store.claims_by_key.get(&key_a).copied(),
        Some(10),
        "the index counts the survivors"
    );
    scene.adapter.check_claims_by_key();
}

/// One claimant deque longer than a slice: tainted-era drops
/// ahead of post-expiry survivors (claims file in pass order).
/// The prune ends the deque at its first survivor, so the cycle
/// completes and the record lands at exact units, whether the
/// deque holds only survivors, drops then survivors, or drops
/// spanning a slice while survivors keep arriving at its back.
/// Units: 1 discovery + 1 identity + 1 key + each drop + the
/// first survivor + 1 finalization, plus identity and key again
/// for each slice that yielded mid-deque.
#[test]
fn object_journal_sweep_long_deque_ends_at_its_first_survivor() {
    for (drops, survivors, appended, units, slices) in [
        (0u64, 100u64, false, 5usize, 1usize),
        (10, 100, false, 15, 1),
        (70, 100, true, 77, 2),
    ] {
        let mut scene = Scene::new(image_default());
        let key_a = scene.attest().key;
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(6_000_000)
        };
        let file = |scene: &mut Scene, admission: u64, filed_pass: u64| {
            scene
                .adapter
                .claim_store.claims
                .edit()
                .entry(identity)
                .or_default()
                .entry(key_a)
                .or_default()
                .push_back(scripted_sweep_claim(admission, filed_pass, (COOKIE, EXEC)));
            scene.adapter.claim_store.claim_counts += 1;
            scene.adapter.claim_store.index_claim(key_a);
        };
        for n in 0..drops {
            file(&mut scene, 100 + n, 0);
        }
        scene
            .adapter
            .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
        for _ in 0..TAINT_TTL_PASSES {
            scene.adapter.tick_fallback_backoff();
        }
        let fresh = scene.adapter.domains.fallback_pass;
        for n in 0..survivors {
            file(&mut scene, 10_000 + n, fresh);
        }
        let mut records = Vec::new();
        let mut spent = Vec::new();
        let mut added = 0u64;
        for _ in 0..8 {
            let mut budget = SCOPED_RECOVERY_SLICE;
            records.extend(scene.adapter.sweep_expired_taints(&mut budget));
            spent.push(SCOPED_RECOVERY_SLICE - budget);
            if !records.is_empty() {
                break;
            }
            if appended {
                let now = scene.adapter.domains.fallback_pass;
                file(&mut scene, 20_000 + added, now);
                added += 1;
            }
        }
        assert_eq!(
            records.len(),
            1,
            "drops {drops}: the long deque completes; spent per slice {spent:?}"
        );
        assert_eq!(
            records[0].pruned_claims, drops as usize,
            "every drop prunes"
        );
        assert_eq!(spent.len(), slices, "drops {drops}: slices {spent:?}");
        assert_eq!(
            spent.iter().sum::<usize>(),
            units,
            "drops {drops}: exact units {spent:?}"
        );
        assert_eq!(
            scene.adapter.claim_store.claim_counts,
            (survivors + added) as usize,
            "every survivor stays"
        );
        assert!(!scene.adapter.image_taint_blocks((COOKIE, EXEC), 0));
        scene.adapter.check_claims_by_key();
    }
}

/// Fix3 B2: a restamp mid-drain adopts the new quarantine and
/// restarts the prune instead of losing the row — every drop
/// lands in exactly one record, which carries the fresh cause
/// once the adopted quarantine expires.
#[test]
fn object_journal_sweep_restamp_mid_drain_adopts_and_records_all() {
    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    for n in 0..60u64 {
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(4_000_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(200 + n, 0, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    let mut budget = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut budget).is_empty());
    assert_eq!(budget, 0, "the first slice drains partially");
    // Fresh contradiction restamps the quarantine mid-drain.
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::ClaimAmbiguity);
    // Drive slices while the clock runs: the drain adopts,
    // restarts, waits out the adopted quarantine (idling
    // slices spend nothing), then records once.
    let mut records = Vec::new();
    let mut idled = false;
    for _ in 0..40 {
        scene.adapter.tick_fallback_backoff();
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        idled |= budget == SCOPED_RECOVERY_SLICE && records.is_empty();
        if !records.is_empty() {
            break;
        }
    }
    assert_eq!(records.len(), 1, "one record for the whole drain");
    assert_eq!(records[0].pruned_claims, 60, "every drop rows");
    assert_eq!(
        records[0].cause,
        Some(TaintCause::ClaimAmbiguity),
        "the record carries the adopted cause"
    );
    assert!(idled, "waiting slices idle at zero units");
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "nothing left");
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "the adopted quarantine served unblocks"
    );
    scene.adapter.check_claims_by_key();
}

/// Fix3 B2: a fresh claim filed mid-drain survives it — the
/// epoch rule keys off filing pass, never slice position.
#[test]
fn object_journal_sweep_fresh_claim_filed_mid_drain_survives() {
    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    for n in 0..10u64 {
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(5_000_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(300 + n, 0, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // A 10-unit slice stops mid-prune deterministically.
    let mut budget = 10;
    assert!(scene.adapter.sweep_expired_taints(&mut budget).is_empty());
    assert_eq!(budget, 0, "the short slice spends all 10");
    // File fresh mid-drain, at the current (post-expiry) pass.
    let fresh = CallIdentity {
        image: (COOKIE, EXEC),
        ..CallIdentity::scripted_for_test(9_999_999)
    };
    scene
        .adapter
        .claim_store.claims
        .edit()
        .entry(fresh)
        .or_default()
        .entry(key_a)
        .or_default()
        .push_back(scripted_sweep_claim(
            777,
            scene.adapter.domains.fallback_pass,
            (COOKIE, EXEC),
        ));
    scene.adapter.claim_store.claim_counts += 1;
    scene.adapter.claim_store.index_claim(key_a);
    let mut records = Vec::new();
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        if !records.is_empty() {
            break;
        }
    }
    assert_eq!(records.len(), 1, "one expiry record");
    assert_eq!(records[0].pruned_claims, 10, "only tainted-era prunes");
    assert_eq!(scene.adapter.claim_store.claim_counts, 1, "the fresh claim survives");
    assert!(
        scene
            .adapter
            .claim_store.claims
            .values()
            .flat_map(|claimants| claimants.values())
            .flat_map(|mine| mine.iter())
            .any(|claim| claim.admission == 777),
        "the survivor is the mid-drain filing"
    );
    scene.adapter.check_claims_by_key();
}

/// Fix3 B2: finalize purges absences bounded — 1 discovery
/// plus 1 finalization plus 75 entries = 77 units over 2
/// slices; state-changing entries remove, neutral ones stay.
#[test]
fn object_journal_sweep_finalize_purges_absences_bounded() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 128,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 8,
        },
    );
    scene.attest();
    for n in 0..70u64 {
        scene
            .adapter
            .note_derived_absence((COOKIE, EXEC), (n, n), function_id("C_CreateObject"));
    }
    // C_Sign is effect-neutral (NEUTRAL_S1_FUNCTIONS): its
    // absences stay. C_GetSlotList is NOT neutral (slot
    // functions purge with the state-changing bucket).
    for n in 100..105u64 {
        scene
            .adapter
            .note_derived_absence((COOKIE, EXEC), (n, n), function_id("C_Sign"));
    }
    assert_eq!(scene.adapter.taint.derived_absent.len(), 75, "75 absences posed");
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // 1 discovery + 0 prune (empty store) + 1 finalization +
    // 75 purge = 77 units. Natives start at (0, 0), the minimum
    // key the Included floor must not skip (regression: the
    // default-floor form excluded it unpaid).
    let mut first = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut first).is_empty());
    assert_eq!(first, 0, "the first slice spends all 64");
    let mut second = SCOPED_RECOVERY_SLICE;
    let records = scene.adapter.sweep_expired_taints(&mut second);
    assert_eq!(records.len(), 1, "one expiry record");
    assert_eq!(second, 64 - 13, "the short slice spends exactly 13");
    assert_eq!(
        scene.adapter.taint.derived_absent.len(),
        5,
        "state-changing purged, neutral kept"
    );
    assert!(
        scene
            .adapter
            .taint.derived_absent
            .values()
            .all(|function| *function == function_id("C_Sign")),
        "only neutral absences survive"
    );
}

/// Fix3 B2: one claim-store cycle serves every pending image —
/// two expired images drain together, each with its exact
/// per-image pruned count.
#[test]
fn object_journal_sweep_one_cycle_serves_every_pending_image() {
    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    for (image, base, count) in [
        ((COOKIE, EXEC), 6_000_000u64, 3),
        ((COOKIE + 1, EXEC), 7_000_000u64, 2),
    ] {
        for n in 0..count {
            let identity = CallIdentity {
                image,
                ..CallIdentity::scripted_for_test(base + n)
            };
            scene
                .adapter
                .claim_store.claims
                .edit()
                .entry(identity)
                .or_default()
                .entry(key_a)
                .or_default()
                .push_back(scripted_sweep_claim(400 + base + n, 0, image));
            scene.adapter.claim_store.claim_counts += 1;
            scene.adapter.claim_store.index_claim(key_a);
        }
        scene
            .adapter
            .taint_image(image, TaintCause::SightingFailure);
    }
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // 2 discovery + 5 identities + 5 keys + 5 claims + 2
    // finalizations = 19 units: one slice drains both.
    let mut budget = SCOPED_RECOVERY_SLICE;
    let records = scene.adapter.sweep_expired_taints(&mut budget);
    assert_eq!(records.len(), 2, "one record per image");
    assert_eq!(budget, 64 - 19, "exact units: {budget}");
    let mut pruned: Vec<(u64, usize)> = records
        .iter()
        .map(|record| (record.image.0, record.pruned_claims))
        .collect();
    pruned.sort();
    assert_eq!(
        pruned,
        [(COOKIE, 3), (COOKIE + 1, 2)],
        "per-image pruned counts"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "nothing left");
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0)
            && !scene.adapter.image_taint_blocks((COOKIE + 1, EXEC), 0),
        "both images unblock"
    );
    scene.adapter.check_claims_by_key();
}

/// Fix3 B2: co-expired images pace finalization across
/// slices — 70 expired taints with empty stores drain as 64
/// discovery + 64 records + (6 discovery + 6 records),
/// never more than 64 records per slice; every image
/// unblocks and the cycle state resets.
#[test]
fn object_journal_sweep_finalize_paces_coexpired_images() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 256,
        },
    );
    for n in 0..70u64 {
        scene
            .adapter
            .taint_image((20_000 + n, 20_000 + n), TaintCause::SightingFailure);
    }
    assert_eq!(scene.adapter.taint.tainted_images.len(), 70, "70 taints posed");
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // Slice one: discovery examines 64, all expired; the
    // exhausted slice yields before prune/finalize.
    let mut first = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut first).is_empty());
    assert_eq!(first, 0, "discovery spends all 64");
    assert_eq!(scene.adapter.taint.sweep_pending.len(), 64, "64 images pending");
    // Slice two: prune (empty store, free) then 64
    // finalizations — the slice records exactly 64.
    let mut second = SCOPED_RECOVERY_SLICE;
    let batch = scene.adapter.sweep_expired_taints(&mut second);
    assert_eq!(batch.len(), 64, "one record per finalized image");
    assert_eq!(second, 0, "64 finalizations spend all 64");
    assert!(
        scene.adapter.taint.sweep_pending.is_empty(),
        "the first batch drains fully"
    );
    // Slice three: discovery resumes the last 6, which
    // finalize in the same slice (6 + 6 units).
    let mut third = SCOPED_RECOVERY_SLICE;
    let rest = scene.adapter.sweep_expired_taints(&mut third);
    assert_eq!(rest.len(), 6, "the tail finalizes");
    assert_eq!(third, 64 - 12, "exact units: {third}");
    assert!(
        scene.adapter.taint.sweep_pending.is_empty() && scene.adapter.taint.tainted_images.is_empty(),
        "nothing pends and no taint remains"
    );
    assert!(
        !scene.adapter.image_taint_blocks((20_000, 20_000), 0),
        "the first image unblocks"
    );
    assert!(
        !scene.adapter.image_taint_blocks((20_069, 20_069), 0),
        "the last image unblocks"
    );
}

/// D1: no read-time expiry unblock — 70 co-expired images,
/// and the 6 the first slice never discovers stay blocked
/// (expired, undiscovered, unpending) until the drain
/// reaches and records them.
#[test]
fn object_journal_sweep_expired_undiscovered_stays_blocked() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 8,
            image_sightings: 256,
        },
    );
    for n in 0..70u64 {
        scene
            .adapter
            .taint_image((20_000 + n, 20_000 + n), TaintCause::SightingFailure);
    }
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    let mut first = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut first).is_empty());
    assert_eq!(first, 0, "discovery spends all 64");
    assert_eq!(scene.adapter.taint.sweep_pending.len(), 64, "64 images pending");
    // The undiscovered tail: expired, unpending, blocked.
    for n in 64..70u64 {
        let image = (20_000 + n, 20_000 + n);
        assert!(
            scene.adapter.taint_expired(image),
            "tail image {n} is expired"
        );
        assert!(
            !scene.adapter.taint.sweep_pending.contains_key(&image),
            "tail image {n} is undiscovered"
        );
        assert!(
            scene.adapter.image_taint_blocks(image, 0),
            "tail image {n} stays blocked (D1: no read-time unblock)"
        );
    }
    // Drain to the end: every image records exactly once and
    // only then unblocks.
    let mut records = 0;
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records += scene.adapter.sweep_expired_taints(&mut budget).len();
    }
    assert_eq!(records, 70, "one record per image, none lost");
    for n in 0..70u64 {
        assert!(
            !scene
                .adapter
                .image_taint_blocks((20_000 + n, 20_000 + n), 0),
            "image {n} unblocks after its record"
        );
    }
}

/// D1 twin: an image that expires mid-drain (while another
/// image's prune owns the slices) stays blocked until its
/// OWN drain records — and each image's pruned count lands
/// in its own record, never the other's.
#[test]
fn object_journal_sweep_mid_drain_expiry_waits_for_own_record() {
    let mut scene = Scene::new(image_default());
    let key_a = scene.attest().key;
    // Image A: 30 tainted-era claims (90 prune units: a
    // multi-slice drain).
    for n in 0..30u64 {
        let identity = CallIdentity {
            image: (COOKIE, EXEC),
            ..CallIdentity::scripted_for_test(8_000_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(500 + n, 0, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    // Image B tainted 10 passes later with 5 claims.
    for _ in 0..10 {
        scene.adapter.tick_fallback_backoff();
    }
    for n in 0..5u64 {
        let identity = CallIdentity {
            image: (COOKIE + 1, EXEC),
            ..CallIdentity::scripted_for_test(8_100_000 + n)
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key_a)
            .or_default()
            .push_back(scripted_sweep_claim(600 + n, 10, (COOKIE + 1, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key_a);
    }
    scene
        .adapter
        .taint_image((COOKIE + 1, EXEC), TaintCause::SightingFailure);
    for _ in 0..6 {
        scene.adapter.tick_fallback_backoff();
    }
    // Pass 16: A expired, B not. Slice one discovers A and
    // starts its 90-unit prune (2 discovery + 62 prune).
    let mut first = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut first).is_empty());
    assert_eq!(first, 0, "slice one spends all 64");
    assert_eq!(scene.adapter.taint.sweep_pending.len(), 1, "only A discovered");
    // B expires mid-A-drain — and stays blocked.
    for _ in 0..10 {
        scene.adapter.tick_fallback_backoff();
    }
    assert!(
        scene.adapter.taint_expired((COOKIE + 1, EXEC)),
        "B expired mid-drain"
    );
    assert!(
        scene.adapter.image_taint_blocks((COOKIE + 1, EXEC), 0),
        "B stays blocked until its own drain"
    );
    // Drain A fully: A's record carries only A's count, B's
    // claims survive A's drain, B still blocks.
    let mut records = Vec::new();
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        records.extend(scene.adapter.sweep_expired_taints(&mut budget));
        if !records.is_empty() {
            break;
        }
    }
    assert_eq!(records.len(), 1, "A records first");
    assert_eq!(records[0].image, (COOKIE, EXEC), "A's record");
    assert_eq!(records[0].pruned_claims, 30, "only A's claims");
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 5,
        "B's claims survive A's drain"
    );
    assert!(
        scene.adapter.image_taint_blocks((COOKIE + 1, EXEC), 0),
        "B still blocks after A's record"
    );
    // B's own drain records B's count, then B unblocks.
    let mut rest = Vec::new();
    for _ in 0..4 {
        let mut budget = SCOPED_RECOVERY_SLICE;
        rest.extend(scene.adapter.sweep_expired_taints(&mut budget));
        if !rest.is_empty() {
            break;
        }
    }
    assert_eq!(rest.len(), 1, "B records");
    assert_eq!(rest[0].pruned_claims, 5, "B's count in B's record");
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE + 1, EXEC), 0),
        "B unblocks after its record"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "nothing left");
    scene.adapter.check_claims_by_key();
}

/// D3: many claimant keys under ONE identity drain one key at
/// a time — no key vector is ever materialized (a restored
/// `keys.collect()` re-pays the identity unit on resume and
/// misses the exact budgets). 1 discovery + 1 identity + 40
/// keys + 40 claims + 1 finalization = 83 units over 2
/// slices; the resume skips the identity re-pay.
#[test]
fn object_journal_sweep_prune_reads_one_key_per_step() {
    let mut scene = Scene::new(image_default());
    let identity = CallIdentity {
        image: (COOKIE, EXEC),
        ..CallIdentity::scripted_for_test(8_200_000)
    };
    for n in 0..40u32 {
        let key = JournalDomainKey {
            domain_tag: 7,
            caller: 1000 + n,
            cookie: COOKIE,
            exec: EXEC,
            router: 3,
            incarnation: 0,
        };
        scene
            .adapter
            .claim_store.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(scripted_sweep_claim(700 + n as u64, 0, (COOKIE, EXEC)));
        scene.adapter.claim_store.claim_counts += 1;
        scene.adapter.claim_store.index_claim(key);
    }
    scene.adapter.check_claims_by_key();
    scene
        .adapter
        .taint_image((COOKIE, EXEC), TaintCause::SightingFailure);
    for _ in 0..TAINT_TTL_PASSES {
        scene.adapter.tick_fallback_backoff();
    }
    // Slice one: 1 discovery + 1 identity + 31 keys + 31
    // claims = 64, yielding mid-identity with the key cursor
    // advanced past the 31st key.
    let mut first = SCOPED_RECOVERY_SLICE;
    assert!(scene.adapter.sweep_expired_taints(&mut first).is_empty());
    assert_eq!(first, 0, "the first slice spends all 64");
    // Slice two: 9 keys + 9 claims + 1 finalization = 19 —
    // no identity re-pay (the collect mutant spends 20).
    let mut second = SCOPED_RECOVERY_SLICE;
    let records = scene.adapter.sweep_expired_taints(&mut second);
    assert_eq!(records.len(), 1, "one expiry record");
    assert_eq!(records[0].pruned_claims, 40, "every key's claim prunes");
    assert_eq!(second, 64 - 19, "exact units: {second}");
    assert_eq!(scene.adapter.claim_store.claim_counts, 0, "nothing left");
    assert!(
        scene.adapter.claim_store.claims.is_empty(),
        "the vacated identity leaves the store"
    );
    assert!(
        !scene.adapter.image_taint_blocks((COOKIE, EXEC), 0),
        "the drained image unblocks"
    );
    scene.adapter.check_claims_by_key();
}
