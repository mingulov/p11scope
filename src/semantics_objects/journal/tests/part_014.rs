
/// One fresh-fingerprint admission that bypasses pairing (pairing
/// expects admission success): a begin that was never ingested,
/// reconstructed into its original event.
fn keepup_admit_fresh(scene: &mut Scene, thread: u64) -> AdmittedInstanceCall {
    use p11scope_ebpf_common::object_journal::decode_journal_record;
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(thread, 1, create, 0);
    let record = decode_journal_record(&begin, &scene.descriptors).expect("fresh begin decodes");
    let JournalRecord::Begin(vbegin) = record else {
        panic!("fresh begin decodes as a begin");
    };
    let event = original_for_validated_begin(&vbegin);
    scene.fixture.admit_original_event("C_CreateObject", event)
}

/// The old retained census as an oracle: unconverted opens plus
/// refused begins per entry-invariant identity, recomputed from
/// scratch.
fn naive_retained_counts(adapter: &JournalAdapter) -> BTreeMap<CallIdentity, usize> {
    let mut counts = BTreeMap::new();
    for entry in adapter.staged.open.values() {
        if entry.converted_ticket.is_none() {
            *counts.entry(identity_of_begin(&entry.begin)).or_default() += 1;
        }
    }
    for refused in &adapter.staged.refused {
        *counts.entry(refused.identity()).or_default() += 1;
    }
    counts
}

/// The index's per-identity member counts, after checking that every
/// open member names a live unconverted entry of that identity and
/// every refused member a held refused shape of it.
fn indexed_retained_counts(adapter: &JournalAdapter) -> BTreeMap<CallIdentity, usize> {
    assert!(!adapter.staged.retained_census_drift, "census never drifts");
    for (identity, members) in &adapter.staged.retained_counts {
        for member in members {
            match member {
                RetainedMember::Open(native) => {
                    let entry = adapter.staged.open.get(native).expect("open member staged");
                    assert!(entry.converted_ticket.is_none(), "open member unconverted");
                    assert_eq!(identity_of_begin(&entry.begin), *identity);
                }
                RetainedMember::Refused(shape) => {
                    assert_eq!(shape.identity, *identity);
                    assert!(
                        adapter.staged.refused.iter().any(|held| held.shape() == *shape),
                        "refused member held"
                    );
                }
            }
        }
    }
    adapter
        .staged.retained_counts
        .iter()
        .map(|(identity, members)| (*identity, members.len()))
        .collect()
}

/// The pre-index per-claim scan: how many retained BEGINs one claim
/// names under the exact shape rules.
fn naive_retained_named(adapter: &JournalAdapter, claim: &AdmittedJournalClaim) -> usize {
    adapter
        .staged.open
        .values()
        .filter(|entry| {
            entry.converted_ticket.is_none() && claim_names_shape(&shape_of_entry(entry), claim)
        })
        .count()
        + adapter
            .staged.refused
            .iter()
            .filter(|entry| claim_names_shape(&entry.shape(), claim))
            .count()
}

/// Deterministic seeded RNG for differential fuzz (no new dependency).
/// Shared with the reservation-table differential test.
pub(crate) struct KeepupRng(u64);

impl KeepupRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "nonempty range");
        self.next() % n
    }
}

#[test]
fn joint_keepup_claim_cost_is_independent_of_retained_count() {
    fn marginal_cost(retained: usize) -> usize {
        let mut scene = keepup_scene_with_retained(retained);
        keepup_attest_paired(&mut scene, 50);
        scene.adapter.reset_test_claim_costs_for_test();
        keepup_attest_paired(&mut scene, 1);
        let (calls, visits, prunes) = scene.adapter.test_claim_costs_for_test();
        assert_eq!(calls, 1, "one measured claim");
        assert_eq!(prunes, 0, "no prune below the claim cap");
        visits + 1
    }
    let low = marginal_cost(100);
    let high = marginal_cost(5_120);
    assert!(
        high < 4 * low,
        "per-claim scan cost must not grow with retained count: {high} vs {low}"
    );
}

#[test]
fn joint_keepup_no_prune_step_at_5120_while_keys_live() {
    let mut scene = keepup_scene_with_retained(5_120);
    scene.adapter.set_prune_oracle_for_test(true);
    keepup_attest_paired(&mut scene, 5_120);
    assert_eq!(scene.adapter.claim_store.claim_counts, 5_120);
    scene.adapter.reset_test_claim_costs_for_test();
    for index in 0..10 {
        let admitted = keepup_admit_fresh(&mut scene, 100_001 + index);
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ClaimsExhausted)
        );
    }
    let (calls, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(calls, 10, "ten measured cap-hit claims");
    assert_eq!(
        prunes, 0,
        "live keys must not pay a prune rebuild per refused claim"
    );
}

#[test]
fn joint_keepup_cap_boundary_twins_5119_5120_5121() {
    let mut scene = keepup_scene_with_retained(5_120);
    scene.adapter.set_prune_oracle_for_test(true);
    keepup_attest_paired(&mut scene, 5_119);
    assert_eq!(scene.adapter.claim_store.claim_counts, 5_119);
    keepup_attest_paired(&mut scene, 1);
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 5_120,
        "the 5,120th claim still fits below the cap check"
    );
    for (step, n) in [5_121, 5_122].into_iter().enumerate() {
        let admitted = keepup_admit_fresh(&mut scene, 200_001 + step as u64);
        assert_eq!(
            scene.adapter.attest_key(&admitted),
            Err(AttestationRefusal::ClaimsExhausted),
            "claim {n} refuses at the cap"
        );
        assert_eq!(scene.adapter.claim_store.claim_counts, 5_120);
    }
}

#[test]
fn joint_keepup_retained_index_matches_naive_scan() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn fuzz(limits: JournalLimits, seed: u64, ops: usize) {
        let mut scene = Scene::new_with_limits(image_default(), limits);
        scene.adapter.set_prune_oracle_for_test(true);
        let mut rng = KeepupRng::new(seed);
        let create = function_id("C_CreateObject");
        let sign = function_id("C_Sign");
        let mut fresh_thread = 100_001u64;
        let mut tracked: Vec<([u8; 224], u32)> = Vec::new();
        for _ in 0..ops {
            match rng.below(10) {
                0..=3 => {
                    let thread = 1 + rng.below(12);
                    let seq = 1 + rng.below(6);
                    let func = if rng.below(2) == 0 { create } else { sign };
                    let begin = begin_bytes(thread, seq, func, 0);
                    scene.ingest(&begin);
                    tracked.push((begin, func));
                }
                4 => {
                    if !tracked.is_empty() {
                        let at = rng.below(tracked.len() as u64) as usize;
                        let (begin, func) = &tracked[at];
                        // The END form must match the BEGIN's function:
                        // present tails validate against the function's
                        // descriptor row, absent tails validate for any.
                        let end = if *func == create {
                            end_bytes(begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 100)
                        } else {
                            end_bytes_absent(begin, 0, ENTRY_NS + 100)
                        };
                        scene.ingest(&end);
                    }
                }
                5 => {
                    let ghost = begin_bytes_shaped(
                        50_001 + rng.below(1_000),
                        1,
                        create,
                        0,
                        (700_000 + rng.next(), rng.next()),
                        SESSION,
                        0,
                        Event::default().capture,
                        None,
                        None,
                        FLAGS,
                    );
                    scene.ingest(&end_bytes_absent(&ghost, 0, ENTRY_NS + 100));
                }
                6 => {
                    if !tracked.is_empty() {
                        let at = rng.below(tracked.len() as u64) as usize;
                        scene.ingest_ordinary(ordinary_for(&tracked[at].0, 0));
                    }
                }
                7 => {
                    if scene.adapter.is_tainted((COOKIE, EXEC)) {
                        continue;
                    }
                    let cap = scene.adapter.limits.open_calls + scene.adapter.limits.refused_begins;
                    for _ in 0..1 + rng.below(3) {
                        scene.attest();
                    }
                    if scene.adapter.claim_store.claim_counts + scene.pending_claims.len() <= cap {
                        scene.prepare_claims();
                    }
                }
                8 => {
                    let admitted = keepup_admit_fresh(&mut scene, fresh_thread);
                    fresh_thread += 1;
                    let floors = scene.adapter.thread_order.physical_return_floors.clone();
                    let naive_named = naive_retained_named(
                        &scene.adapter,
                        &AdmittedJournalClaim {
                            admission: 0,
                            return_ns: 0,
                            returned: admitted
                                .journal_call_fingerprint()
                                .expect("fresh admission carries a fingerprint"),
                            rv: admitted.s1_facts().rv,
                            filed_pass: 0,
                        },
                    );
                    let cap = scene.adapter.limits.open_calls + scene.adapter.limits.refused_begins;
                    let at_cap = scene.adapter.claim_store.claim_counts >= cap;
                    let dirty_before = scene.adapter.claim_store.claims_prune_dirty;
                    let naive_drop: usize = scene
                        .adapter
                        .claim_store.claims
                        .values()
                        .flat_map(|claimants| claimants.iter())
                        .filter(|(key, _)| !scene.adapter.key_is_live(**key))
                        .map(|(_, ordinals)| ordinals.len())
                        .sum();
                    let pre_count = scene.adapter.claim_store.claim_counts;
                    scene.adapter.reset_test_claim_costs_for_test();
                    let result = scene.adapter.attest_key(&admitted);
                    // Both oracles apply whenever the claim check is
                    // actually reached (past key binding).
                    let reached = !matches!(
                        result,
                        Err(AttestationRefusal::ImageTainted
                            | AttestationRefusal::KeysExhausted
                            | AttestationRefusal::Stopped
                            | AttestationRefusal::ImageSealed)
                    );
                    if reached {
                        let fp = admitted
                            .journal_call_fingerprint()
                            .expect("fresh admission carries a fingerprint");
                        let expect_stale = floors
                            .get(&fp.pid_tgid)
                            .is_some_and(|floor| fp.entry_ns < *floor)
                            && naive_named != 1;
                        assert_eq!(
                            result == Err(AttestationRefusal::InvocationStale),
                            expect_stale,
                            "stale branch must match the naive retained count"
                        );
                    }
                    if reached && at_cap {
                        let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
                        assert_eq!(
                            prunes,
                            u64::from(dirty_before),
                            "prune runs exactly when dirty"
                        );
                        if !dirty_before {
                            assert_eq!(naive_drop, 0, "a skipped prune must drop nothing");
                        }
                        let dropped = if dirty_before { naive_drop } else { 0 };
                        assert_eq!(
                            scene.adapter.claim_store.claim_counts,
                            pre_count - dropped + usize::from(result.is_ok()),
                            "prune drops exactly the dead-key claims"
                        );
                    }
                }
                _ => {
                    match rng.below(4) {
                        0 => {
                            let image = if rng.below(20) == 0 {
                                (COOKIE, EXEC)
                            } else {
                                (900_000 + rng.next(), rng.next())
                            };
                            // Cause incidental: this fuzz taints to stress
                            // census/prune paths, not a contradiction.
                            scene.adapter.taint_image(
                                image,
                                TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
                            );
                        }
                        1 => {
                            scene.adapter.void_staged();
                        }
                        2 => {
                            if let Some((fp, key)) =
                                scene
                                    .adapter
                                    .claim_store.claims
                                    .iter()
                                    .next()
                                    .and_then(|(fp, claimants)| {
                                        claimants.keys().next().map(|key| (*fp, *key))
                                    })
                            {
                                scene.adapter.consume_claim(&fp, key);
                            }
                        }
                        _ => {
                            // Flag-death plus an immediate below-cap
                            // push: simulates a seal-flag death (the
                            // push announces it via rule (b), exactly
                            // as a setter announcement would before
                            // any at-cap claim).
                            let cap = scene.adapter.limits.open_calls
                                + scene.adapter.limits.refused_begins;
                            if scene.adapter.claim_store.claim_counts < cap
                                && !scene.adapter.is_tainted((COOKIE, EXEC))
                                && let Some(key) = scene.adapter.domains.keys.keys().next().copied()
                            {
                                scene
                                    .adapter
                                    .domains.keys
                                    .edit()
                                    .get_mut(&key)
                                    .expect("key held")
                                    .refused = true;
                                let admitted = keepup_admit_fresh(&mut scene, fresh_thread);
                                fresh_thread += 1;
                                scene
                                    .adapter
                                    .attest_key(&admitted)
                                    .expect("below-cap push announces the death");
                            }
                        }
                    }
                }
            }
            assert_eq!(
                indexed_retained_counts(&scene.adapter),
                naive_retained_counts(&scene.adapter),
                "index must match the naive scan after every op"
            );
        }
    }
    fuzz(JournalLimits::policy(), 0x1234_5678_9abc_def1, 600);
    fuzz(
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 4,
        },
        0xdead_beef_cafe_f00d,
        600,
    );
}

#[test]
fn joint_keepup_retained_index_exact_across_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    scene.adapter.set_prune_oracle_for_test(true);
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let bootstrap = scene.bootstrap(proof, 0);
    for round in 1..=4u64 {
        scene.attest();
        let begin = begin_bytes(1, round, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50 + round,
        ));
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
        let success = scene.seal(&bootstrap).expect("round seals");
        assert_eq!(success.prefix.settled().len(), 1);
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
    }
}

/// A claim with the staged BEGIN's return words, read as a fresh
/// return of that exact entry, optionally with a different session.
fn keepup_claim_for_begin(begin: &ValidatedJournalBegin, session: u64) -> AdmittedJournalClaim {
    AdmittedJournalClaim {
        admission: 0,
        return_ns: 0,
        filed_pass: 0,
        returned: CallFingerprint {
            image: (begin.image_cookie(), begin.image_exec()),
            function: begin.descriptor() - 1,
            pid_tgid: begin.pid_tgid(),
            entry_ns: begin.entry_ns(),
            slot: begin.slot(),
            session,
            mechanism: begin.entry_mechanism(),
            capture: begin.capture(),
            slot_id: begin.slot_id(),
            flags: begin.call_flags(),
            user_type: begin.user_type(),
        },
        rv: 0,
    }
}

/// The identity index narrows the scan but never replaces the
/// shape rules: a claim sharing a staged BEGIN's identity whose
/// returned session the producer could not have written is named
/// by no entry, open or refused, exactly as the per-claim scan
/// decides; the agreeing claim is named once.
#[test]
fn joint_keepup_retained_index_keeps_rewrite_rules() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 4,
        },
    );
    let create = function_id("C_CreateObject");
    let open = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&open), JournalDisposition::BeginAdmitted);
    let refused = begin_bytes(2, 1, create, 0);
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::BeginRefusedCapacity
    );
    let open_begin = scene.adapter.staged.open.values().next().expect("one open").begin;
    let refused_shape = scene.adapter.staged.refused[0].shape();
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
    let identity = identity_of_begin(&open_begin);
    let agreeing = keepup_claim_for_begin(&open_begin, open_begin.session_word());
    let foreign = keepup_claim_for_begin(&open_begin, open_begin.session_word() ^ 0x10);
    assert_eq!(naive_retained_named(&scene.adapter, &agreeing), 1);
    assert_eq!(scene.adapter.staged.retained_named(&identity, &agreeing), 1);
    assert_eq!(naive_retained_named(&scene.adapter, &foreign), 0);
    assert_eq!(
        scene.adapter.staged.retained_named(&identity, &foreign),
        0,
        "an identity match with a disagreeing session names nothing"
    );
    // The refused member obeys the same rules through its fixed shape.
    let mut refused_agreeing = agreeing;
    refused_agreeing.returned.pid_tgid = refused_shape.identity.pid_tgid;
    refused_agreeing.returned.entry_ns = refused_shape.identity.entry_ns;
    refused_agreeing.returned.session = refused_shape.entry.session;
    let mut refused_foreign = refused_agreeing;
    refused_foreign.returned.session ^= 0x10;
    let refused_identity = refused_shape.identity;
    assert_eq!(refused_agreeing.returned.identity(), refused_identity);
    assert_eq!(naive_retained_named(&scene.adapter, &refused_agreeing), 1);
    assert_eq!(
        scene
            .adapter
            .staged.retained_named(&refused_identity, &refused_agreeing),
        1
    );
    assert_eq!(naive_retained_named(&scene.adapter, &refused_foreign), 0);
    assert_eq!(
        scene
            .adapter
            .staged.retained_named(&refused_identity, &refused_foreign),
        0
    );
}

/// Census drift never panics a release observer: a lost member marks
/// the census, and the next claim read rebuilds it from the staged
/// entries and answers exactly. (Debug builds stop at the removal;
/// this twin poses the drifted state directly.)
#[test]
fn joint_keepup_retained_census_drift_rebuilds_exactly() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let staged = scene.adapter.staged.open.values().next().expect("one open").begin;
    let identity = identity_of_begin(&staged);
    let claim = keepup_claim_for_begin(&staged, staged.session_word());
    // Drift: the census lost the member, as a missed update would.
    scene.adapter.staged.retained_counts.clear();
    scene.adapter.staged.retained_census_drift = true;
    assert_eq!(scene.adapter.staged.retained_named(&identity, &claim), 1);
    assert!(!scene.adapter.staged.retained_census_drift, "the read rebuilt it");
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
}

/// Debug builds stop at a census removal that finds no member.
#[test]
#[should_panic(expected = "retained census drift")]
fn joint_keepup_retained_census_drift_stops_debug_builds() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let (native, staged) = scene
        .adapter
        .staged.open
        .iter()
        .map(|(native, entry)| (*native, entry.begin))
        .next()
        .expect("one open");
    scene.adapter.staged.retained_counts.clear();
    scene
        .adapter
        .staged.retained_member_dec(identity_of_begin(&staged), RetainedMember::Open(native));
}

#[test]
fn joint_keepup_prune_drops_only_dead_keys_and_makes_room() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    // Four A-begins fill the open table; four B-begins take the
    // refused shelf.
    for thread in 1..=4u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let mut b_begins = Vec::new();
    for thread in 5..=8u64 {
        let begin = begin_bytes_image(thread, 1, create, 0, (COOKIE + 1, EXEC));
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginRefusedCapacity
        );
        b_begins.push(begin);
    }
    // Four claims per key fill the store exactly.
    keepup_attest_paired(&mut scene, 4);
    for begin in &b_begins {
        scene.admit_other_end(
            &mut other,
            "C_CreateObject",
            &end_bytes(begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50),
        );
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, 8);
    assert!(!scene.adapter.claim_store.claims_prune_dirty);
    let key_a = scene.attest().key;
    // Killing B's image (a real setter) dirties the prune without
    // touching A's live claims. Cause incidental to the control.
    scene.adapter.taint_image(
        (COOKIE + 1, EXEC),
        TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
    );
    assert!(scene.adapter.claim_store.claims_prune_dirty);
    assert_eq!(scene.adapter.claim_store.claim_counts, 8);
    assert_eq!(
        indexed_retained_counts(&scene.adapter),
        naive_retained_counts(&scene.adapter)
    );
    // The next at-cap claim prunes exactly B's dead claims, makes
    // room, and succeeds.
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_001);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_store.claim_counts, 5);
    assert!(!scene.adapter.claim_store.claims_prune_dirty);
    for claimants in scene.adapter.claim_store.claims.values() {
        for key in claimants.keys() {
            assert_eq!(*key, key_a, "only A's live claims survive");
        }
    }
}

#[test]
fn joint_keepup_prune_flag_announced_by_later_push() {
    // A flag-death the setter did not announce (simulated by a direct
    // write): the next below-cap push for the dead key announces it
    // via rule (b), so the following at-cap claim still prunes.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 4,
            thread_floors: 64,
            refused_begins: 4,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    for thread in 1..=8u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        let expected = if thread <= 4 {
            JournalDisposition::BeginAdmitted
        } else {
            JournalDisposition::BeginRefusedCapacity
        };
        assert_eq!(scene.ingest(&begin), expected);
    }
    keepup_attest_paired(&mut scene, 8);
    assert_eq!(scene.adapter.claim_store.claim_counts, 8);
    assert!(!scene.adapter.claim_store.claims_prune_dirty);
    let key = *scene.adapter.domains.keys.keys().next().expect("one key");
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&key)
        .expect("key held")
        .refused = true;
    assert!(!scene.adapter.claim_store.claims_prune_dirty);
    // Make room and push for the dead key: rule (b) announces it.
    let (fp, _) = scene
        .adapter
        .claim_store.claims
        .iter()
        .next()
        .and_then(|(fp, claimants)| claimants.keys().next().map(|_| *fp))
        .map(|fp| (fp, key))
        .expect("claims filed");
    scene.adapter.consume_claim(&fp, key);
    assert_eq!(scene.adapter.claim_store.claim_counts, 7);
    let admitted = keepup_admit_fresh(&mut scene, 100_001);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("below-cap push succeeds");
    assert!(scene.adapter.claim_store.claims_prune_dirty);
    // The at-cap claim prunes all eight dead claims and succeeds.
    // Rule (b) re-announces: the surviving claim is pruneable too.
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_002);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_store.claim_counts, 1);
    assert!(scene.adapter.claim_store.claims_prune_dirty);
    // Fill again: the next at-cap claim prunes once more.
    for thread in 100_003..100_010u64 {
        let admitted = keepup_admit_fresh(&mut scene, thread);
        scene
            .adapter
            .attest_key(&admitted)
            .expect("below-cap push succeeds");
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, 8);
    scene.adapter.reset_test_claim_costs_for_test();
    let admitted = keepup_admit_fresh(&mut scene, 100_010);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("room after second prune");
    let (_, _, prunes) = scene.adapter.test_claim_costs_for_test();
    assert_eq!(prunes, 1);
    assert_eq!(scene.adapter.claim_store.claim_counts, 1);
}

#[test]
fn joint_keepup_lost_begin_claims_cleared_by_loss_void() {
    // A claim whose BEGIN never arrives (ring loss) is never
    // consumed, but it cannot pile up across seals: clean seals
    // leave the orphan count flat, and the collection that
    // observes the loss voids staged state including every claim.
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    const PAIRED: usize = 64;
    const ORPHANS: usize = 32;
    for thread in 1..=PAIRED as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let proof = scene.attest_calls(PAIRED);
    scene.prepare_claims();
    for thread in 0..ORPHANS as u64 {
        let admitted = keepup_admit_fresh(&mut scene, 100_001 + thread);
        scene
            .adapter
            .attest_key(&admitted)
            .expect("orphan claim files");
    }
    assert_eq!(scene.adapter.claim_store.claim_counts, PAIRED + ORPHANS);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("clean seal succeeds");
    assert_eq!(
        scene.adapter.claim_store.claim_counts, ORPHANS,
        "paired claims convert; orphans persist across a clean seal"
    );
    // A second clean generation converts without touching orphans:
    // no growth without new loss.
    for thread in (PAIRED + 1) as u64..=(2 * PAIRED) as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    for _ in 0..PAIRED {
        scene.attest();
    }
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_store.claim_counts, PAIRED + ORPHANS);
    scene.seal(&bootstrap).expect("second clean seal succeeds");
    assert_eq!(
        scene.adapter.claim_store.claim_counts, ORPHANS,
        "orphan count stays flat across clean seals"
    );
    // The collection that observes the ring loss voids everything
    // staged, orphans included.
    scene.bind_session_drain();
    let begin = begin_bytes(2 * PAIRED as u64 + 1, 1, create, 0);
    let mut script = BusyScript::new(vec![begin.to_vec()]);
    script.discard_bump = Some((1, ORPHANS as u64));
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let collection = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!(collection.discarded_delta, ORPHANS as u64);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("observed loss voids the seal");
    assert_eq!(failure.gap, JournalGap::Discarded);
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the loss void disposes every claim, orphans included"
    );
    assert!(
        scene.adapter.claim_store.claims.is_empty(),
        "no orphan fingerprint survives the void"
    );
}

#[test]
fn joint_keepup_sync_return_lost_abandon_consumes_its_claim() {
    // A sync-return-result-lost abandonment loses the outcome, not
    // the BEGIN: the begin still converts under its claim, so no
    // orphan is left behind.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.ingest_ordinary(ordinary_for(&begin, 0));
    // The fence sits strictly above the corroborated bound, so the
    // frontier must cover it: one pad record.
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_store.claim_counts, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("corroborated bound seals");
    assert!(success.prefix.settled().iter().any(|call| call.abandoned));
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the abandoned call's claim converted with its begin"
    );
}

#[test]
fn joint_keepup_seal_validation_census_is_linear_in_retained() {
    // The live-feed seal attributes every converting call: with a
    // full open table the paid seal scan visits each retained entry
    // and each identity once, not once per candidate, and its
    // prepaid conversion is linear in the table.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    const OPENS: usize = 1_024;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=OPENS as u64 {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    let proof = scene.attest_calls(OPENS);
    scene.prepare_claims();
    assert_eq!(scene.adapter.claim_store.claim_counts, OPENS);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.adapter.reset_test_claim_costs_for_test();
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    let visits = scene.adapter.barrier_row_visits_for_test();
    let units = scene.adapter.seal_scan_units_for_test();
    let success = scene.seal(&bootstrap).expect("full table seals");
    assert_eq!(success.prefix.settled().len(), OPENS);
    assert_eq!(
        scene.adapter.barrier_row_visits_for_test() - visits,
        OPENS,
        "one scan visit per retained entry, not per candidate"
    );
    let units = scene.adapter.seal_scan_units_for_test() - units;
    assert!(
        units >= 2 * OPENS && units <= bound,
        "rows + identities + linear prepay: {units} within {bound}"
    );
}

/// The whole reservation `seal_next_bounded` takes from the semantic
/// pool before a seal: the retained result bound plus the replay
/// steps and the temporary call locator.
fn keepup_seal_reservation(scene: &Scene) -> usize {
    let bounds = super::seal_replay::ReplayBounds::sample(&scene.adapter, &scene.model)
        .expect("replay bounds");
    super::joint_audit::result_storage_bound(&scene.adapter, &scene.model)
        .and_then(|bytes| bytes.checked_add(bounds.retained_bytes()?))
        .and_then(|bytes| bytes.checked_add(bounds.temporary_bytes()?))
        .expect("bounded reservation")
}
