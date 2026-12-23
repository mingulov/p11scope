
#[test]
fn joint_keepup_seal_reservation_fits_the_pool_at_the_retained_cap() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SEMANTIC_TRANSITION_SCRATCH};
    // The pool keeps its permanent transition scratch charge; the
    // seal must fit beside it and beside the retained calls' own
    // charges, so it may take at most half of what remains.
    let budget = (SEMANTIC_RESOURCE_LIMIT - SEMANTIC_TRANSITION_SCRATCH) / 2;
    let small = keepup_seal_reservation(&keepup_scene_with_retained(16));
    assert!(
        small <= budget,
        "16 retained calls reserve {small} > {budget}"
    );
    // Grows linearly: doubling the retained calls at most doubles
    // the reservation (a quadratic bound quadruples it).
    let half = keepup_seal_reservation(&keepup_scene_with_retained(2_560));
    let full = keepup_seal_reservation(&keepup_scene_with_retained(5_120));
    assert!(
        full <= half.checked_mul(2).unwrap(),
        "2,560 -> 5,120 retained calls: {half} -> {full} bytes"
    );
    // 5,120 (full open table plus full refused shelf) is the most a
    // seal can ever retain: a 10k calls/s feed that falls behind
    // reaches it, and the seal still fits the pool.
    assert!(
        full <= budget,
        "5,120 retained calls reserve {full} bytes > {budget}"
    );
}

#[test]
fn joint_keepup_seal_result_stays_within_its_linear_bound_under_broad_retirement() {
    use super::joint_audit::{outcome_storage, result_storage_bound};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY};
    // Broad retirement under a long run of failing destroys: every
    // created view is live when the first ambiguous destroy from
    // another session retires every alias and ends every compatible
    // session (the device-loss path). The later destroys find nothing
    // live and emit nothing more; the bound charges once per object,
    // not once per call.
    const CREATES: u64 = 256;
    const DESTROYS: u64 = 768;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let destroy = function_id("C_DestroyObject");
    for thread in 1..=CREATES {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            0x7000 + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let mut proof = scene.attest_calls(CREATES as usize);
    for thread in CREATES + 1..=CREATES + DESTROYS {
        let mut begin = begin_bytes(thread, 1, destroy, 0);
        put_u64(&mut begin, 80, OTHER);
        put_u64(&mut begin, 88, 0x9000 + thread);
        begin[126] = 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes(
            &begin,
            OBJECT_ACTION_DESTROY,
            pkcs11_types::CkRv::DEVICE_ERROR.0,
            ENTRY_NS + 60,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
        proof = scene.attest_session_function(OTHER, "C_DestroyObject");
    }
    scene.prepare_claims();
    let bootstrap = scene.bootstrap(proof, 0);
    let bound = result_storage_bound(&scene.adapter, &scene.model).expect("bound");
    let categories = super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model)
        .expect("category bound");
    let success = scene.seal(&bootstrap).expect("broad scene seals");
    assert_effects_within(categories, &success.effects.effects);
    assert_eq!(
        success.prefix.settled().len(),
        (CREATES + DESTROYS) as usize
    );
    let count = |want: fn(&ObjectEffect) -> bool| {
        success.effects.effects.iter().filter(|e| want(e)).count()
    };
    let created = count(|e| matches!(e, ObjectEffect::Created { .. }));
    let retired = count(|e| matches!(e, ObjectEffect::Retired { .. }));
    assert_eq!(created, CREATES as usize, "every create mints a view");
    assert_eq!(
        retired, CREATES as usize,
        "broad retirement reaches every view, once"
    );
    let actual = outcome_storage(&Ok(success)).expect("sized outcome");
    assert!(actual <= bound, "actual {actual} > bound {bound}");
}

/// Effects of one seal outcome, per [`SealEffectBound`] category.
#[derive(Debug, Default)]
struct SealEffectCounts {
    lifetime_ends: usize,
    downgrades: usize,
    session_ends: usize,
    invalidations: usize,
    direct: usize,
}

fn seal_effect_counts(effects: &[ObjectEffect]) -> SealEffectCounts {
    let mut counts = SealEffectCounts::default();
    for effect in effects {
        match effect {
            ObjectEffect::Retired { .. }
            | ObjectEffect::AccessEnded { .. }
            | ObjectEffect::Destroyed { .. } => counts.lifetime_ends += 1,
            ObjectEffect::Downgraded { .. } => counts.downgrades += 1,
            ObjectEffect::SessionEnded { .. } => counts.session_ends += 1,
            ObjectEffect::MetadataInvalidated { .. } => counts.invalidations += 1,
            _ => counts.direct += 1,
        }
    }
    counts
}

/// Every category of an applied seal's effects stays within its own
/// bound, and the total within the retained count bound.
fn assert_effects_within(
    bound: super::joint_audit::SealEffectBound,
    effects: &[ObjectEffect],
) -> SealEffectCounts {
    let counts = seal_effect_counts(effects);
    assert!(
        counts.lifetime_ends <= bound.lifetime_ends,
        "lifetime ends {counts:?} > {bound:?}"
    );
    assert!(
        counts.downgrades <= bound.downgrades,
        "downgrades {counts:?} > {bound:?}"
    );
    assert!(
        counts.session_ends <= bound.session_ends,
        "session ends {counts:?} > {bound:?}"
    );
    assert!(
        counts.invalidations <= bound.invalidations,
        "invalidations {counts:?} > {bound:?}"
    );
    assert!(
        counts.direct <= bound.direct,
        "direct {counts:?} > {bound:?}"
    );
    assert!(
        effects.len() <= bound.total().expect("bounded total"),
        "{} effects > {bound:?}",
        effects.len()
    );
    counts
}

const POPULATED_KEY_BASE: u64 = 0x7000;

/// Ingest `views` creates (one per thread, distinct result handles)
/// in the scene's session and attest them.
fn populate_created_views(scene: &mut Scene, views: u64) -> JournalDomainProof {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let create = function_id("C_CreateObject");
    for thread in 1..=views {
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            POPULATED_KEY_BASE + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    scene.attest_calls(views as usize)
}

/// One establishing C_GetAttributeValue on `handle` from `session`.
fn ingest_establishing_get(
    scene: &mut Scene,
    thread: u64,
    sequence: u64,
    session: u64,
    handle: u64,
) {
    let getattr = function_id("C_GetAttributeValue");
    let begin = begin_bytes_shaped(
        thread,
        sequence,
        getattr,
        0,
        (COOKIE, EXEC),
        session,
        0,
        capture::MECHANISM_NONE | capture::OUTPUT_NULL,
        Some((handle, 1)),
        None,
        FLAGS,
    );
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes_getattr(
        &begin,
        0,
        ENTRY_NS + 55,
        &[(1, 1, 3), (2, 1, 0), (5, 1, 2048)],
    );
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.attest_session_function(session, "C_GetAttributeValue");
}

/// One call on `handle` from `session` with an explicit action and rv.
#[allow(clippy::too_many_arguments)] // Fixture shaper: every record word explicit.
fn ingest_handle_call(
    scene: &mut Scene,
    thread: u64,
    sequence: u64,
    name: &str,
    action: u8,
    session: u64,
    handle: u64,
    rv: u64,
) {
    let mut begin = begin_bytes(thread, sequence, function_id(name), 0);
    put_u64(&mut begin, 80, session);
    put_u64(&mut begin, 88, handle);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, action, rv, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    scene.attest_session_function(session, name);
}

#[test]
fn joint_keepup_seal_effects_stay_within_their_categories_on_a_populated_model() {
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_GET, OBJECT_ACTION_SET};
    // A large existing model and a tiny seal: every broad category
    // fires once per existing record. Seal 1 creates N views and
    // establishes their metadata; seal 2 is two calls. A successful
    // cross-session C_SetAttributeValue invalidates every compatible
    // view, then CKR_CRYPTOKI_NOT_INITIALIZED downgrades, retires and
    // ends everything. The count is about 3N + sessions, so the
    // per-object broad terms are required: two calls alone allow
    // only a few hundred effects.
    const VIEWS: u64 = 512;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, VIEWS);
    let bootstrap = scene.bootstrap(proof, 0);
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let created = scene.seal(&bootstrap).expect("creates seal");
    assert_effects_within(bound, &created.effects.effects);
    for thread in 1..=VIEWS {
        ingest_establishing_get(&mut scene, thread, 2, SESSION, POPULATED_KEY_BASE + thread);
    }
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let established = scene.seal(&bootstrap).expect("reads seal");
    let counts = assert_effects_within(bound, &established.effects.effects);
    assert!(
        counts.direct >= VIEWS as usize,
        "every read establishes: {counts:?}"
    );
    let objects_before = scene.model.audit_loss_record_counts().0;
    assert_eq!(objects_before, VIEWS as usize, "one view per create");
    let thread = VIEWS + 1;
    ingest_handle_call(
        &mut scene,
        thread,
        1,
        "C_SetAttributeValue",
        OBJECT_ACTION_SET,
        OTHER,
        POPULATED_KEY_BASE + 1,
        0,
    );
    ingest_handle_call(
        &mut scene,
        thread + 1,
        1,
        "C_GetAttributeValue",
        OBJECT_ACTION_GET,
        SESSION,
        POPULATED_KEY_BASE + 2,
        pkcs11_types::CkRv::CRYPTOKI_NOT_INITIALIZED.0,
    );
    scene.prepare_claims();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let effects = match scene.seal(&bootstrap) {
        Ok(success) => success.effects.effects,
        Err(failure) => failure.effects.effects,
    };
    let counts = assert_effects_within(bound, &effects);
    eprintln!(
        "populated seal: {} effects {counts:?} bound {bound:?} total {:?}",
        effects.len(),
        bound.total()
    );
    let views = VIEWS as usize;
    assert!(
        counts.invalidations >= views,
        "the cross-session write invalidates every view: {counts:?}"
    );
    assert!(
        counts.downgrades >= views && counts.lifetime_ends >= views,
        "the finalize-class return downgrades and retires every view: {counts:?}"
    );
    assert!(counts.session_ends >= 1, "{counts:?}");
    assert!(
        effects.len() >= 3 * views,
        "about 3N effects: {}",
        effects.len()
    );
}

#[test]
fn joint_keepup_seal_metadata_rearm_stays_within_the_input_term() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_SET;
    // One view, its metadata re-armed and invalidated again and again
    // inside one seal: reads establish it, cross-session writes
    // invalidate it. Each invalidation after the first needs its own
    // establishing input, so they stay within one per object plus
    // one per input handle.
    const ROUNDS: u64 = 64;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("create seals");
    let handle = POPULATED_KEY_BASE + 1;
    for round in 0..ROUNDS {
        ingest_establishing_get(&mut scene, 2, 2 * round + 1, SESSION, handle);
        ingest_handle_call(
            &mut scene,
            3,
            2 * round + 1,
            "C_SetAttributeValue",
            OBJECT_ACTION_SET,
            OTHER,
            handle,
            0,
        );
    }
    scene.prepare_claims();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    let success = scene.seal(&bootstrap).expect("re-arm history seals");
    let counts = assert_effects_within(bound, &success.effects.effects);
    eprintln!("re-arm seal: {counts:?} bound {bound:?}");
    assert!(
        counts.invalidations >= ROUNDS as usize,
        "every read re-arms one invalidation: {counts:?}"
    );
}

#[test]
fn joint_keepup_seal_promoted_creations_count_their_result_term() {
    use crate::semantics_objects::{MAX_INPUT_HANDLES, MAX_RESULT_HANDLES};
    use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_CREATE, OBJECT_ACTION_SET};
    // R2 promotion arms in-seal creations: a view created during
    // the seal carries established facts without any `establish`,
    // so a later cross-session write in the same seal
    // invalidates it. The invalidation bound counts those
    // promotions explicitly: one per existing object, one per
    // input handle (`establish` re-arms) and one per result
    // handle (creation promotions).
    const CREATES: u64 = 4;
    const OTHER: u64 = SESSION ^ 0x0101;
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=CREATES {
        let mut begin = begin_bytes(thread, 1, create, 0);
        // Requested pair 0: class/private, RSA, 2048 — all
        // promote to established on the OK return.
        let cells = [(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)];
        for (index, (kind, status, value)) in cells.iter().enumerate() {
            let base = 128 + index * 4;
            begin[base] = *kind;
            begin[base + 1] = *status;
            begin[base + 2..base + 4].copy_from_slice(&value.to_le_bytes());
        }
        begin[160] = cells.len() as u8;
        begin[161] = 1;
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        let end = end_bytes_result(
            &begin,
            OBJECT_ACTION_CREATE,
            0,
            ENTRY_NS + 50,
            POPULATED_KEY_BASE + thread,
        );
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let _ = scene.attest_calls(CREATES as usize);
    let mut begin = begin_bytes(CREATES + 1, 1, function_id("C_SetAttributeValue"), 0);
    put_u64(&mut begin, 80, OTHER);
    put_u64(&mut begin, 88, POPULATED_KEY_BASE + 1);
    begin[126] = 1;
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    let end = end_bytes(&begin, OBJECT_ACTION_SET, 0, ENTRY_NS + 60);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let proof = scene.attest_session_function(OTHER, "C_SetAttributeValue");
    scene.prepare_claims();
    let bootstrap = scene.bootstrap(proof, 0);
    let calls = scene.adapter.staged.open.len();
    let (objects, _) = scene.model.audit_loss_record_counts();
    let bound =
        super::joint_audit::SealEffectBound::sample(&scene.adapter, &scene.model).expect("bound");
    assert_eq!(objects, 0, "no view exists before the seal");
    assert_eq!(
        bound.invalidations,
        objects + calls * MAX_INPUT_HANDLES + calls * MAX_RESULT_HANDLES,
        "promoted creations count their result term"
    );
    let bytes =
        super::joint_audit::result_storage_bound(&scene.adapter, &scene.model).expect("byte bound");
    let success = scene.seal(&bootstrap).expect("creations seal");
    let counts = assert_effects_within(bound, &success.effects.effects);
    eprintln!("promotion seal: {counts:?}");
    assert_eq!(
        counts.invalidations, CREATES as usize,
        "the cross-session write invalidates every promoted view: {counts:?}"
    );
    let actual = super::joint_audit::outcome_storage(&Ok(success)).expect("sized outcome");
    assert!(actual <= bytes, "actual {actual} > bound {bytes}");
}

#[test]
fn joint_keepup_seal_reservation_fits_the_pool_on_a_populated_model() {
    use crate::semantics_edge::resources::{SEMANTIC_RESOURCE_LIMIT, SEMANTIC_TRANSITION_SCRATCH};
    // The model is shared by every application of one capture and
    // prunes lazily, so long runs carry many existing records into
    // every seal. With the full retained call cap (open table plus
    // refused shelf) over a populated model, the seal still fits.
    let budget = (SEMANTIC_RESOURCE_LIMIT - SEMANTIC_TRANSITION_SCRATCH) / 2;
    let mut scene = Scene::new(image_default());
    let proof = populate_created_views(&mut scene, 1_024);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creates seal");
    let populated = keepup_seal_reservation(&scene);
    let (objects, _) = scene.model.audit_loss_record_counts();
    assert_eq!(objects, 1_024);
    assert!(
        populated <= budget,
        "1,024 existing views reserve {populated} > {budget}"
    );
    let full = keepup_seal_reservation(&keepup_scene_with_retained(5_120));
    // Existing records cost a fixed few hundred bytes each: the
    // largest model (65,536 views, 16,384 sessions) beside the full
    // retained cap still fits.
    let per_view = populated
        .checked_sub(keepup_seal_reservation(&Scene::new(image_default())))
        .expect("populated reserves more")
        / 1_024;
    let worst = full + per_view * 65_536 + per_view * 16_384;
    assert!(
        worst <= budget,
        "full calls {full} + capped model at {per_view} B/record = {worst} > {budget}"
    );
}

#[test]
fn joint_keepup_live_feed_claim_cost_flat_while_converting() {
    // The live feed churns: begins convert under their claims
    // while new claims arrive. The marginal claim stays at one
    // index probe, the census stays exact across conversion, and
    // every claim is consumed.
    const ROUNDS: usize = 8;
    const BATCH: usize = 64;
    let mut scene = Scene::new(image_default());
    scene.adapter.set_prune_oracle_for_test(true);
    let create = function_id("C_CreateObject");
    let mut bootstrap = None;
    for round in 0..ROUNDS {
        for member in 0..BATCH {
            let thread = (round * BATCH + member) as u64 + 1;
            let begin = begin_bytes(thread, 1, create, 0);
            assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        }
        let mut proof = None;
        for _ in 0..BATCH {
            proof = Some(scene.attest());
        }
        if bootstrap.is_none() {
            bootstrap = Some(scene.bootstrap(proof.expect("round attests"), 0));
        }
        if round == ROUNDS - 1 {
            scene.adapter.reset_test_claim_costs_for_test();
        }
        scene.prepare_claims();
        if round == ROUNDS - 1 {
            let (calls, visits, prunes) = scene.adapter.test_claim_costs_for_test();
            assert_eq!(calls, BATCH as u64, "one measured claim per call");
            assert_eq!(visits, BATCH, "one index probe per claim");
            assert_eq!(prunes, 0, "no prune below the claim cap");
        }
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
        let success = scene
            .seal(bootstrap.as_ref().expect("round zero bootstraps"))
            .expect("round seals");
        assert_eq!(success.prefix.settled().len(), BATCH);
        assert_eq!(
            indexed_retained_counts(&scene.adapter),
            naive_retained_counts(&scene.adapter)
        );
    }
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "the live feed consumes every claim"
    );
}

#[test]
fn joint_keepup_phase_trace_records_claim_samples() {
    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    for thread in 1..=3u64 {
        scene.ingest(&begin_bytes(thread, 1, create, 0));
    }
    keepup_attest_paired(&mut scene, 1);
    assert!(
        scene.adapter.take_phase_trace_for_test().is_empty(),
        "tracing stays off by default"
    );
    scene.adapter.set_phase_trace_for_test(true);
    keepup_attest_paired(&mut scene, 1);
    keepup_attest_paired(&mut scene, 1);
    let trace = scene.adapter.take_phase_trace_for_test();
    assert_eq!(trace.len(), 2, "one sample per claim");
    assert!(
        trace.iter().all(|s| s.phase == TestCostPhase::Claim),
        "claims record claim samples"
    );
    let durations: Vec<u64> = trace.iter().map(|s| s.duration_ns).collect();
    assert_eq!(durations.len(), 2, "one duration per sample");
    assert!(
        scene.adapter.take_phase_trace_for_test().is_empty(),
        "taking drains the trace"
    );
}

#[test]
fn object_journal_session_exec_birth_observes_genuine_producers() {
    // C1: Session-owned exec-marker birth end to end with zero
    // scripted birth constructors. Observation pulls the genuine
    // producers (a natively published READY marker naming the
    // admitted exec, a real admission control row, live held
    // custody, the sealed successful attachment, the admitted
    // image); the issued grant attests; a FRESH publisher run at
    // seal re-observes and converts.
    use crate::attach::observe_exec_birth;
    use p11scope_ebpf_common::journal_marker::ready_word;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let paired_begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    let paired_end = end_bytes(&paired_begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted).expect("key attests");
    let (row, control, wins) = publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    assert_eq!(wins, 1, "one real admission wins");
    let mut rows = NativeBirthRows { row, control };
    let (token, evidence) = observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("genuine producers observe");
    assert_eq!(evidence.image(), (COOKIE, EXEC));
    assert_eq!(evidence.marker_word(), ready_word(EXEC));
    assert_eq!(evidence.admission_failed(), 0);
    assert_eq!(evidence.attach_generation(), scene.closure_generation());
    assert_eq!(
        evidence.custody(),
        scene.fixture.binding().pin().start_time().unwrap()
    );
    let grant = SessionBirthGrant::issue_for_native_row_test(
        &token,
        proof,
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
        evidence,
    );
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let birth = BootstrapReceipt::attest(&scene.adapter, &grant).expect("observed grant attests");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    // Fresh native bytes at seal: a second publisher run, pulled
    // through a new reader — never the first run's words.
    let (fresh_row, fresh_control, _) =
        publisher.publish_stamped(&["0", "1"], scene.closure_generation());
    let mut fresh_rows = NativeBirthRows {
        row: fresh_row,
        control: fresh_control,
    };
    let (_, fresh) = observe_exec_birth(
        &mut fresh_rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("fresh words re-observe");
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    scene
        .seal_explicit(&audit, &birth, frontier, fresh)
        .expect("observed birth seals");
}

#[test]
fn object_journal_session_exec_birth_checks_generation() {
    // C1a(a): the exec witness requires READY plus matching
    // image/generation: the observed row's exec_attach_gen must
    // equal the sealed closure's minted generation, and the
    // evidence carries the observed word. Sweep native generations
    // under the fixed sealed closure: every non-equal value
    // refuses, only the equal one observes.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    let closure = scene.closure_generation();
    let mut sweep = vec![0u64, 1, 99, closure, closure.wrapping_add(1)];
    sweep.sort_unstable();
    sweep.dedup();
    assert!(sweep.len() >= 2, "the sweep brackets the closure");
    for native_gen in sweep {
        let (row, control, _) = publisher.publish_stamped(&["0", "1"], native_gen);
        assert_eq!(
            row.exec_attach_gen, native_gen,
            "the publisher stamps the swept word"
        );
        let mut rows = NativeBirthRows { row, control };
        let outcome = observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted,
        );
        if native_gen == closure {
            let (_, evidence) = outcome.expect("the equal generation observes");
            assert_eq!(evidence.attach_generation(), closure);
        } else {
            assert_eq!(
                outcome,
                Err(BirthObservationRefusal::GenerationMismatch),
                "native gen {native_gen} under closure {closure} refuses"
            );
        }
    }
}

#[test]
fn object_journal_session_birth_observation_refuses_per_producer() {
    // C1: every genuine producer gates observation with its own
    // finite refusal; nothing mints on any failure. Every row
    // below is natively published (only the publisher argv varies);
    // only the row-read ERRORS are injected.
    use crate::attach::{BirthObservationRefusal, observe_exec_birth};
    use p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP;

    let publisher = NativePublisher::build();
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).expect("key attests");
    // Marker readback: unpublished, dirty and foreign-exec native
    // words are not this birth's publication. (The admitted exec
    // is 0, so exec 1 is foreign.)
    for args in [
        &["0", "0", "0", "0", "1"][..],
        &["0", "0", "1"][..],
        &["1"][..],
    ] {
        let (row, control, _) = publisher.publish(args);
        let mut rows = NativeBirthRows { row, control };
        assert_eq!(
            observe_exec_birth(
                &mut rows,
                scene.fixture.binding(),
                scene.fixture.attachment(),
                &admitted
            ),
            Err(BirthObservationRefusal::MarkerNotReady),
            "publisher [{:?}]",
            args
        );
    }
    // Admission control, all natively produced: an admit/exec
    // mismatch trips the failed latch; 2^24 real admits spend
    // the cap exactly (failed still clear); 2^24 - 1 admits observe.
    let (ready_row, _, _) = publisher.publish(&["0", "1"]);
    let (_, latched, latched_wins) = publisher.publish(&["0", "1", "0", "1"]);
    assert_eq!(latched_wins, 0, "mismatch admits nothing");
    assert_eq!(latched.failed, 1, "mismatch trips the latch natively");
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: latched,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::LatchTripped)
    );
    let (ready_row, spent, spent_wins) = publisher.publish(&["0", "16777216"]);
    assert_eq!(spent_wins, MARKER_ADMIT_CAP);
    assert_eq!((spent.spent, spent.failed), (MARKER_ADMIT_CAP, 0));
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: spent,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::SpentExhausted)
    );
    let (ready_row, nearly, nearly_wins) =
        publisher.publish_stamped(&["0", "16777215"], scene.closure_generation());
    assert_eq!(nearly_wins, MARKER_ADMIT_CAP - 1);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control: nearly,
    };
    observe_exec_birth(
        &mut rows,
        scene.fixture.binding(),
        scene.fixture.attachment(),
        &admitted,
    )
    .expect("below-cap control observes");
    // Attachment: a seal under another domain is not this
    // admission's successful attachment.
    let foreign_scene = Scene::new(image_default());
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            foreign_scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::AttachmentMismatch)
    );
    // Binding: the held pin must be bound to the admitted
    // domain/image/caller — any other naming refuses. Each cross
    // is genuinely bound under its own name and live pid, then
    // crossed against the admitted call. One image has one
    // holder, so a genuine cross always differs in caller too;
    // each cross below differs in caller plus the named
    // dimension (image, domain, image again).
    let (domain, image, _, _) = admitted.journal_binding();
    let mut crossed_children = Vec::new();
    let mut crossed = Vec::new();
    for (cross_domain, cross_image) in [
        (
            domain,
            ImageIdentity {
                task_cookie: image.task_cookie,
                exec_id: image.exec_id + 1,
            },
        ),
        (NativeDomainId::mint(), image),
        (
            domain,
            ImageIdentity {
                task_cookie: image.task_cookie,
                exec_id: image.exec_id + 2,
            },
        ),
    ] {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        crossed.push(
            scene
                .fixture
                .bind_extra(child.id(), cross_domain, cross_image),
        );
        crossed_children.push(child);
    }
    for misnamed in crossed {
        let (ready_row, control, _) = publisher.publish(&["0", "1"]);
        let mut rows = NativeBirthRows {
            row: ready_row,
            control,
        };
        assert_eq!(
            observe_exec_birth(
                &mut rows,
                scene.fixture.binding_for(misnamed),
                scene.fixture.attachment(),
                &admitted
            ),
            Err(BirthObservationRefusal::BindingMismatch)
        );
    }
    for mut child in crossed_children {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    // Row reads: an unreadable marker or control row refuses (the
    // present side of each pair is real published bytes).
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = FaultyRows {
        row: None,
        control: Some(control),
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::RowUnreadable)
    );
    let mut rows = FaultyRows {
        row: Some(ready_row),
        control: None,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::RowUnreadable)
    );
    // Custody, last: reaping the fixture's own incarnation kills
    // the exact pin the primary binding holds. The binding still
    // names the admitted triple, so custody — not naming — refuses.
    scene.fixture.child.kill().unwrap();
    scene.fixture.child.wait().unwrap();
    let (ready_row, control, _) = publisher.publish(&["0", "1"]);
    let mut rows = NativeBirthRows {
        row: ready_row,
        control,
    };
    assert_eq!(
        observe_exec_birth(
            &mut rows,
            scene.fixture.binding(),
            scene.fixture.attachment(),
            &admitted
        ),
        Err(BirthObservationRefusal::CustodyLost)
    );
}
