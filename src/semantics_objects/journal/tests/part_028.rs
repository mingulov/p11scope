
/// The void preservation twins of the per-call evidence rule: a staged
/// effect-free abandonment whose corroborating ordinary return already
/// proved a lifecycle negative is not neutral, so the void keeps the
/// key's doom; the clean-return twin keeps the key live.
#[test]
fn void_with_corroborated_negative_read_abandonment_dooms_key() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    use pkcs11_types::CkRv;
    for (rv, doomed) in [
        (CkRv::OK.0, false),
        (CkRv::SESSION_HANDLE_INVALID.0, true),
        (CkRv::OBJECT_HANDLE_INVALID.0, true),
        (CkRv::CRYPTOKI_NOT_INITIALIZED.0, true),
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_GetAttributeValue");
        let getattr = function_id("C_GetAttributeValue");
        let outer = begin_bytes(1, 1, getattr, 0);
        scene.ingest(&outer);
        assert_eq!(
            scene.ingest_ordinary(ordinary_for(&outer, rv)),
            JournalDisposition::ReturnObserved
        );
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_EXEC_EXIT, (COOKIE, EXEC));
        assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
        let bootstrap = scene.bootstrap(proof, 0);
        let frontier = scene.adapter.consumed_frontier();
        let faulted = JournalAuditReceipt::scripted(
            7,
            8,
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
            .expect_err("fault audit voids");
        assert_eq!(failure.gap, JournalGap::FaultChanged);
        let refused = scene
            .adapter
            .domains.keys
            .get(&proof.key)
            .expect("voided key")
            .refused
            || scene.adapter.image_refused((COOKIE, EXEC));
        assert_eq!(refused, doomed, "rv={rv:#x}");
    }
}

#[test]
fn object_journal_conversion_capacity_refusal_propagates_effects() {
    // Carryover 10: a capacity refusal on the production conversion
    // path (model.begin inside the seal) publishes its invalidation
    // effects to the seal failure before anything further — admit()
    // must not drop them.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    // Shrink ONLY the model: the journal stages every begin, the
    // model holds two pending calls.
    scene.model = ObjectSemantics::with_limits(crate::semantics_objects::ObjectLimits {
        pending_calls: 2,
        ..crate::semantics_objects::ObjectLimits::policy()
    });
    let proof = scene.attest_calls(4);
    let create = function_id("C_CreateObject");
    // One creation settles first: its live view is what the later
    // refusal retires.
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 40));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("creation seals");
    assert_eq!(scene.model.project().usage.pending_calls, 0);
    // Three opens convert into two model slots: the third begin
    // refuses capacity on the conversion path.
    scene.ingest(&begin_bytes(1, 2, create, 0));
    scene.ingest(&begin_bytes(1, 3, create, 0));
    scene.ingest(&begin_bytes(1, 4, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal(&bootstrap)
        .expect_err("model capacity refuses the seal");
    assert_eq!(failure.gap, JournalGap::ModelRefused);
    assert!(
        failure.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Retired {
                reason: super::ObjectGap::PendingCapacity,
                ..
            }
        )),
        "conversion refusal reaches seal effects: {:?}",
        failure.effects.effects
    );
}

#[test]
fn object_journal_empty_resumption_waits_for_history() {
    // C2: a fault voids benign staged history; one unrelated
    // ordinary record then advances the frontier. Naming the void
    // fence with no new staged history certifies nothing, so the
    // resumption waits (BoundNotReady) instead of succeeding; new
    // staged history above the fence recovers.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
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
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let waiting = scene
        .seal_at(&resume, 8)
        .expect_err("empty resumption waits for history");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // Genuinely new staged history above the fence recovers. The
    // void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let recovered = scene.seal_at(&resume, 8).expect("new history recovers");
    assert_eq!(recovered.prefix.settled().len(), 1);
}

#[test]
fn object_journal_return_witness_binds_exact_invocation() {
    // C3: an ordinary CALL corroborates a staged BEGIN only for the
    // exact retained invocation: same image, same process, exact
    // entry-time agreement plus the scalar call identity. A foreign
    // process/image or a different entry instant never becomes the
    // bounded-loss upper cut.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let mut foreign_image = ordinary_for(&begin, 0);
    foreign_image.image.task_cookie += 1;
    assert_eq!(
        scene.ingest_ordinary(foreign_image),
        JournalDisposition::OrdinaryCounted
    );
    let mut foreign_process = ordinary_for(&begin, 0);
    foreign_process.pid_tgid ^= 0xFFFF_FFFF_0000_0000;
    assert_eq!(
        scene.ingest_ordinary(foreign_process),
        JournalDisposition::OrdinaryCounted
    );
    // Same return instant, different entry instant: not this call.
    let mut foreign_entry = ordinary_for(&begin, 0);
    foreign_entry.duration_ns = 50;
    assert_eq!(
        scene.ingest_ordinary(foreign_entry),
        JournalDisposition::OrdinaryCounted
    );
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&begin, 0)),
        JournalDisposition::ReturnObserved
    );

    // The same binding guards refused begins, end to end: a foreign
    // return leaves the bound unready instead of minting a
    // LostOutcome upper cut from another invocation.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 1,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest();
    scene.attest_session_function(0x1111_1111_1111_1111, "C_CreateObject");
    let mut first = begin_bytes(1, 1, create, 0);
    put_u64(&mut first, 80, 0x1111_1111_1111_1111);
    scene.ingest(&first);
    let second = begin_bytes(1, 2, create, 0);
    assert_eq!(
        scene.ingest(&second),
        JournalDisposition::BeginRefusedCapacity
    );
    let mut foreign = ordinary_for(&second, 0);
    foreign.image.exec_id ^= 0x0F0F_0F0F_0F0F_0F0F;
    assert_eq!(
        scene.ingest_ordinary(foreign),
        JournalDisposition::OrdinaryCounted
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let unready = scene
        .seal(&bootstrap)
        .expect_err("foreign witness leaves the bound unready");
    assert_eq!(unready.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&second, 0)),
        JournalDisposition::ReturnObserved
    );
    // The frontier must cover the bound's authority before the seal
    // claims it.
    let mut pad = ordinary_for(&second, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bound = scene.seal(&bootstrap).expect("exact witness bounds");
    assert_eq!(bound.prefix.settled().len(), 1);
}

/// A refused invocation burns only its own exact admission. Keep
/// the retained call open so its H8 receipt names that admission
/// even when the refused call's bound moves the bootstrap floor.
fn retained_and_refused_claim_identity(refused_first: bool) {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    let mut second = begin_bytes(2, 1, create, 0);
    put_u64(&mut second, 48, ENTRY_NS + 1_000);
    scene.adapter.limits.open_calls = usize::from(!refused_first);
    scene.ingest(&first);
    scene.adapter.limits.open_calls = usize::from(refused_first);
    scene.ingest(&second);
    let refused = if refused_first { &first } else { &second };
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(refused, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(refused, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    scene.prepare_claims();
    let expected = scene.paired_admissions[&if refused_first { 2 } else { 1 }];
    let seal = scene
        .seal(&bootstrap)
        .expect("bounded refusal with one retained open seals");
    assert_eq!(seal.prefix.settled().len(), 1);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        expected,
        "the refused call cannot burn the retained invocation's H0 admission"
    );
    assert_eq!(seal.prefix.open_keys().len(), 1);
}

#[test]
fn object_journal_c2_retained_then_refused_claim_identity() {
    retained_and_refused_claim_identity(false);
}

#[test]
fn object_journal_c2_refused_then_retained_claim_identity() {
    retained_and_refused_claim_identity(true);
}

#[test]
fn object_journal_c2_ambiguous_overlap_reversed_returns_keeps_claims() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    let mut second = begin_bytes(2, 1, create, 0);
    second[24..32].copy_from_slice(&first[24..32]);
    second[48..56].copy_from_slice(&first[48..56]);
    scene.ingest(&first);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    scene.prepare_claims();
    let claims = scene.adapter.claim_store.claims.clone();
    let count = scene.adapter.claim_store.claim_counts;
    let bootstrap = scene.bootstrap(proof, 0);
    let outcome = scene.seal(&bootstrap);
    assert_eq!(
        scene.adapter.claim_store.claims, claims,
        "ambiguous conversion must consume no invocation's claim"
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, count);
    assert_eq!(
        outcome
            .expect_err("identical physical tuple needs explicit correlation refusal")
            .gap,
        JournalGap::ImageTainted
    );
    assert!(scene.model.project().objects.is_empty());
    let retry = scene
        .seal(&bootstrap)
        .expect_err("ambiguity remains unresolved");
    assert_eq!(retry.gap, JournalGap::ImageTainted);
    assert_eq!(scene.adapter.claim_store.claims, claims);
}

#[test]
fn object_journal_c2_consumed_identity_stays_stale_after_1025_calls() {
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignUpdate");
    let begin = begin_bytes(1, 1, function, 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
    let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let first = scene
        .fixture
        .admit_original_event("C_SignUpdate", native.payload_base().event);
    let proof = scene.adapter.attest_key(&first).unwrap();
    scene.ingest(&begin);
    scene.ingest(&end);
    let bootstrap = scene.bootstrap(proof, 0);
    let delayed = scene.seal(&bootstrap).unwrap();
    assert_eq!(
        delayed.prefix.settled()[0].key.admission(),
        first.h0_ordinal()
    );
    assert_eq!(
        scene.adapter.attest_key(&first),
        Err(AttestationRefusal::InvocationStale)
    );
    for sequence in 2..=1_026 {
        scene.attest_function("C_SignUpdate");
        let begin = begin_bytes(1, sequence, function, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes_absent(&begin, 0, ENTRY_NS + 50));
        scene.seal(&bootstrap).unwrap();
    }
    assert_eq!(
        scene.adapter.attest_key(&first),
        Err(AttestationRefusal::InvocationStale)
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 0);
    assert_eq!(scene.adapter.thread_order.physical_return_floors.len(), 1);
    assert_eq!(
        delayed.prefix.settled()[0].key.admission(),
        first.h0_ordinal(),
        "late seal retains its actual original H0 identity"
    );
}

#[test]
fn object_journal_c2_new_native_ticket_cannot_recycle_old_physical_entry() {
    for new_ticket in [false, true] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest_function("C_SignUpdate");
        let function = function_id("C_SignUpdate");
        let first = begin_bytes(1, 1, function, 0);
        scene.ingest(&first);
        scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
        scene.seal(&scene.bootstrap(proof, 0)).unwrap();
        let floor = scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)];
        scene.adapter.void_staged(); // Bounded direct-guard reset test.
        let mut replay = begin_bytes_image(
            if new_ticket { 2 } else { 1 },
            if new_ticket { 1 } else { 2 },
            function,
            0,
            (COOKIE, EXEC + 1),
        );
        replay[24..32].copy_from_slice(&first[24..32]);
        replay[48..56].copy_from_slice(&first[48..56]);
        assert_eq!(
            scene.ingest(&replay),
            JournalDisposition::Contradiction(JournalContradiction::SequenceRegression)
        );
        assert_eq!(
            scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)],
            floor,
            "void/exec/native ticket never reset the physical fence"
        );
        assert_eq!(scene.adapter.claim_store.claim_counts, 0);
    }
}

#[test]
fn object_journal_c2_namespace_capacity_spares_tracked_namespace() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            thread_floors: 1,
            ..JournalLimits::policy()
        },
    );
    let proof = scene.attest_function("C_SignUpdate");
    let function = function_id("C_SignUpdate");
    let first = begin_bytes(1, 1, function, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).unwrap();
    let mut refused = begin_bytes_image(1, 2, function, 0, (COOKIE + 1, EXEC));
    put_u64(&mut refused, 24, invocation_pid(2));
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    assert_eq!(
        scene.adapter.claim_store.claim_counts, 0,
        "capacity burns no unrelated claim"
    );
    scene.attest_function("C_SignUpdate");
    let healthy = begin_bytes(1, 2, function, 0);
    scene.ingest(&healthy);
    scene.ingest(&end_bytes_absent(&healthy, 0, ENTRY_NS + 50));
    assert_eq!(scene.seal(&bootstrap).unwrap().prefix.settled().len(), 1);
    assert_eq!(scene.adapter.thread_order.physical_return_floors.len(), 1);
}

#[test]
fn object_journal_c2_unique_unconsumed_start_exception_is_bounded_guard_only() {
    let mut scene = Scene::new(image_default());
    let begin = begin_bytes(1, 1, function_id("C_SignUpdate"), 0);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    scene.ingest(&begin);
    // Deliberately inject only the later fence for this guard-unit
    // test: normal full-image attribution currently holds unclaimed
    // outer STARTs, so this is not end-to-end ingress evidence.
    scene
        .adapter
        .thread_order.physical_return_floors
        .insert(native.pid_tgid(), native.entry_ns() + 10_000);
    let event = original_for_validated_begin(&native);
    let admitted = scene.fixture.admit_original_event("C_SignUpdate", event);
    scene
        .adapter
        .attest_key(&admitted)
        .expect("unique retained unconsumed START owns its delayed original return");
    let mut foreign = event;
    foreign.ts_ns -= 1;
    let wrong = scene.fixture.admit_original_event("C_SignUpdate", foreign);
    assert_eq!(
        scene.adapter.attest_key(&wrong),
        Err(AttestationRefusal::InvocationStale)
    );
    assert_eq!(scene.adapter.claim_store.claim_counts, 1);
}

#[test]
fn object_journal_c2_equal_next_entry_and_previous_return_is_healthy() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_function("C_SignUpdate");
    let function = function_id("C_SignUpdate");
    let first = begin_bytes(1, 1, function, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes_absent(&first, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).unwrap();
    let previous_return = scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)];
    scene.attest_function("C_SignUpdate");
    let mut next = begin_bytes(1, 2, function, 0);
    put_u64(&mut next, 48, previous_return);
    assert_eq!(scene.ingest(&next), JournalDisposition::BeginAdmitted);
    scene.ingest(&end_bytes_absent(&next, 0, ENTRY_NS + 50));
    assert_eq!(scene.seal(&bootstrap).unwrap().prefix.settled().len(), 1);
    assert_eq!(
        scene.adapter.thread_order.physical_return_floors[&invocation_pid(1)],
        previous_return + 50
    );
}

#[test]
fn object_journal_c2_foreign_begin_identity_never_burns_original_claim() {
    for changed in 0..4 {
        let mut scene = Scene::new(image_default());
        let function = function_id("C_SignUpdate");
        let begin = begin_bytes(1, 1, function, 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 50);
        let JournalRecord::End(native) = decode_journal_record(&end, &scene.descriptors).unwrap()
        else {
            panic!("END")
        };
        let admitted = scene
            .fixture
            .admit_original_event("C_SignUpdate", native.payload_base().event);
        let proof = scene.adapter.attest_key(&admitted).unwrap();
        let mut foreign = begin;
        match changed {
            0 => put_u64(&mut foreign, 24, invocation_pid(2)),
            1 => put_u64(&mut foreign, 48, invocation_entry_ns(1, 1) + 1),
            2 => put_u32(&mut foreign, 104, fixture_slot(function).unwrap() + 1),
            _ => put_u64(&mut foreign, 32, COOKIE + 1),
        }
        scene.ingest(&foreign);
        scene.ingest(&end_bytes_absent(&foreign, 0, ENTRY_NS + 50));
        let claims = scene.adapter.claim_store.claims.clone();
        scene
            .seal(&scene.bootstrap(proof, 0))
            .expect_err("different physical identity is not the admitted original");
        assert_eq!(scene.adapter.claim_store.claims, claims);
        assert_eq!(scene.adapter.claim_store.claim_counts, 1);
    }
}

#[test]
fn object_journal_c2_adapter_refuses_independent_drain_namespace() {
    let mut scene = Scene::new(image_default());
    let admitted = scene.fixture.admit();
    scene.adapter.attest_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&scene.producers(), &admitted).unwrap();
    scene.adapter.bind_session_drain(&grant).unwrap();
    let mut other = Scene::new(image_default());
    other.retained_events = crate::events::EventsDomain::test_standin(8);
    let foreign = other.fixture.admit();
    scene.adapter.attest_key(&foreign).unwrap();
    let grant = SessionDrainGrant::observe(&other.producers(), &foreign).unwrap();
    assert_eq!(
        scene.adapter.bind_session_drain(&grant),
        Err(DrainBindRefusal::DrainConflict)
    );
    let same_cursor = crate::attach::SessionDrainProducers::test_pair(
        other.fixture.domain(),
        scene.retained_events.clone(),
    );
    let grant = SessionDrainGrant::observe(&same_cursor, &foreign).unwrap();
    scene
        .adapter
        .bind_session_drain(&grant)
        .expect("native domains can share the same retained Session cursor");
}

/// Direct era/request guard: production currently has no era-revival
/// path, so this deliberately scripts the mismatched request only.
#[test]
fn object_journal_c2_failure_scope_preserves_full_era() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let receipt = scene.bootstrap(proof, 0);
    let next_era = BootstrapReceipt::scripted(
        JournalDomainProof {
            era: proof.era + 1,
            ..proof
        },
        BirthKind::ExecMarker,
        0,
        scene.closure_generation(),
    );
    let old_failure = scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &receipt,
        ObjectEffects::default(),
    );
    assert!(old_failure.affects_domain(receipt.domain()));
    assert!(!old_failure.affects_domain(next_era.domain()));
    let audit = scene.audit();
    let frontier = scene.adapter.consumed_frontier();
    let failure = scene
        .seal_explicit(
            &audit,
            &next_era,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&next_era),
        )
        .expect_err("unknown requested era is inert");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert!(!failure.affects_domain(receipt.domain()));
    assert!(!failure.affects_domain(next_era.domain()));
    assert!(
        old_failure.affects_domain(receipt.domain()),
        "scope is an immutable snapshot"
    );
    scene
        .seal(&receipt)
        .expect("the actual current era remains healthy");
    let global = scene.adapter.global_failure(JournalGap::Stopped);
    let SealFailureScope::AffectedDomains(domains) = global.scope else {
        panic!("global snapshot")
    };
    assert_eq!(domains.len(), 1);
    assert_eq!(std::mem::size_of::<ObjectDomain>(), 40);
    assert!(domains.capacity() <= scene.adapter.limits.domain_keys);
    eprintln!(
        "C2 scoped-loss storage: {} domains, {} requested bytes; maximum {} bytes",
        domains.len(),
        domains.capacity() * std::mem::size_of::<ObjectDomain>(),
        JournalLimits::policy().domain_keys * std::mem::size_of::<ObjectDomain>()
    );
}

#[test]
fn object_journal_c2_same_shape_reversed_returns_keep_actual_h0_identity() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignInit");
    let capture = capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL;
    let first = begin_bytes_shaped(
        1,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        1,
        capture,
        Some((7, 1)),
        None,
        FLAGS,
    );
    let mut second = begin_bytes_shaped(
        2,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        1,
        capture,
        Some((7, 1)),
        None,
        FLAGS,
    );
    put_u64(&mut second, 48, invocation_entry_ns(1, 1) + 10);
    let first_end = end_bytes(&first, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 60);
    let second_end = end_bytes(&second, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 20);
    // H0 admits in physical return order, opposite native BEGIN order.
    let JournalRecord::End(second_return) =
        decode_journal_record(&second_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_second = scene
        .fixture
        .admit_original_event("C_SignInit", second_return.payload_base().event);
    let proof = scene.adapter.attest_key(&admitted_second).unwrap();
    let JournalRecord::End(first_return) =
        decode_journal_record(&first_end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let admitted_first = scene
        .fixture
        .admit_original_event("C_SignInit", first_return.payload_base().event);
    scene.adapter.attest_key(&admitted_first).unwrap();
    scene.ingest(&first);
    scene.ingest(&second);
    scene.ingest(&second_end);
    scene.ingest(&first_end);
    let seal = scene
        .seal(&scene.bootstrap(proof, 0))
        .expect("distinct physical identities need no rank inference");
    assert_eq!(seal.prefix.settled().len(), 2);
    assert_eq!(
        seal.prefix.settled()[0].key.admission(),
        admitted_first.h0_ordinal()
    );
    assert_eq!(
        seal.prefix.settled()[1].key.admission(),
        admitted_second.h0_ordinal()
    );
    let mut s1 = crate::semantics_edge::EdgeSemantics::default();
    s1.observe(admitted_second.s1_facts());
    s1.observe(admitted_first.s1_facts());
    assert_eq!(
        (s1.calls(), s1.started(), s1.cancelled(), s1.unknown()),
        (2, 2, 1, 0)
    );
    assert_eq!(
        s1.completed(),
        0,
        "identity binding invents no S1 completion"
    );
}

/// The safe-entry producer reads the mechanism word only at return,
/// so the staged BEGIN carries NONE + sentinel while the H0 admission
/// (and the END) carry VALUE + word. Claims are keyed by the
/// entry-invariant identity and checked against the BEGIN through the
/// producer's rewrite rules, so the claim names its own BEGIN and the
/// seal certifies. Exact fingerprint equality left this shape
/// Unclaimed and held the seal on `BoundNotReady` (the live wedge of
/// the first linked `--system --key-operations` seal).
#[test]
fn object_journal_return_read_mechanism_claim_seals() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS;
    use p11scope_ebpf_common::{MECH_NONE, capture};
    let mut scene = Scene::new(image_default());
    let function = function_id("C_SignInit");
    let begin = begin_bytes_shaped(
        1,
        1,
        function,
        0,
        (COOKIE, EXEC),
        SESSION,
        MECH_NONE,
        capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        Some((7, 1)),
        None,
        FLAGS,
    );
    scene.ingest(&begin);
    let mut end = end_bytes(&begin, OBJECT_ACTION_ACCESS, 0, ENTRY_NS + 60);
    // The return probe's rewrite: VALUE + word over the entry's NONE
    // + sentinel, at the END event's mechanism/capture offsets.
    put_u64(&mut end, 24 + 48, 1);
    put_u32(
        &mut end,
        24 + 280,
        capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
    );
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let returned = staged.payload_base().event;
    assert_eq!(returned.mechanism, 1);
    assert_eq!(
        returned.capture & capture::MECHANISM_MASK,
        capture::MECHANISM_VALUE,
        "the twin models the return rewrite, not equality-by-copy"
    );
    let admitted = scene.fixture.admit_original_event("C_SignInit", returned);
    let JournalRecord::Begin(native) = decode_journal_record(&begin, &scene.descriptors).unwrap()
    else {
        panic!("BEGIN")
    };
    let admitted_fp = admitted
        .journal_call_fingerprint()
        .expect("the paired return files a claim");
    assert_ne!(
        (native.entry_mechanism(), native.capture()),
        (admitted_fp.mechanism, admitted_fp.capture),
        "entry-side vs return-side words diverge"
    );
    assert_eq!(
        admitted_fp.identity(),
        identity_of_begin(&native),
        "the entry-invariant identity agrees"
    );
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("paired return attests");
    let sealed = scene.seal(&scene.bootstrap(proof, 0));
    assert!(
        sealed.is_ok(),
        "the return-read claim names its BEGIN: {:?}",
        sealed.err().map(|failure| failure.gap)
    );
}

/// One production-shaped enriched call: the BEGIN keeps the safe
/// entry's words, the END carries the return rewrites of the real
/// shared return constructor, and the H0 admission is the END's own
/// return event (`forge` lets a twin admit a different return).
/// Returns the scene after ingest and attestation, plus the proof.
fn enriched_claim_scene(
    name: &str,
    rewrite: impl FnOnce(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    ),
    forge: impl FnOnce(&mut Event),
) -> (Scene, JournalDomainProof) {
    let (begin, end) = producer_agreement_pair(name, rewrite);
    let mut scene = Scene::new(image_default());
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    let JournalRecord::End(staged) = decode_journal_record(&end, &scene.descriptors).unwrap()
    else {
        panic!("END")
    };
    let mut returned = staged.payload_base().event;
    forge(&mut returned);
    let admitted = scene.fixture.admit_original_event(name, returned);
    let proof = scene
        .adapter
        .attest_key(&admitted)
        .expect("the paired return attests");
    (scene, proof)
}

/// Every return rewrite the producer makes keeps the admission claim
/// on its own staged BEGIN: absent session to `SESSION_NONE`
/// (`C_Initialize`, `C_Finalize`, `C_CloseAllSessions`: the BPF entry
/// sets `SESSION_NONE` for a call with no session argument while the
/// journal BEGIN keeps word 0), the returned `C_OpenSession` handle
/// (read only at return), and the
/// mechanism read at return (VALUE, including the value 0 of
/// `CKM_RSA_PKCS_KEY_PAIR_GEN`, or UNREADABLE with the read failure).
/// The seal certifies each one.
#[test]
fn object_journal_return_enriched_claims_seal() {
    use p11scope_ebpf_common::{MECH_NONE, SESSION_NONE};
    type Rewrite = fn(
        &mut p11scope_ebpf_common::CallStart,
        &mut p11scope_ebpf_common::object_flow::ReturnEventFacts,
    );
    let cases: [(&str, &str, Rewrite); 7] = [
        ("C_Initialize", "absent-session", |_, _| {}),
        ("C_Finalize", "absent-session", |_, _| {}),
        ("C_CloseAllSessions", "absent-session", |_, _| {}),
        ("C_OpenSession", "returned-handle", |_, _| {}),
        ("C_SignInit", "mechanism-value", |_, _| {}),
        ("C_SignInit", "mechanism-value-zero", |_, facts| {
            facts.mechanism = 0;
        }),
        ("C_SignInit", "mechanism-unreadable", |_, facts| {
            facts.mechanism = MECH_NONE;
            facts.capture_flags = (facts.capture_flags & !capture::MECHANISM_MASK)
                | capture::MECHANISM_UNREADABLE
                | capture::ARG_READ_FAILURE;
        }),
    ];
    for (name, shape, rewrite) in cases {
        let (mut scene, proof) = enriched_claim_scene(name, rewrite, |_| {});
        let begin = scene
            .adapter
            .staged.open
            .values()
            .next()
            .expect("staged BEGIN")
            .begin;
        let returned = scene.adapter.staged.open.values().next().unwrap().end.unwrap();
        let returned = returned.end.payload_base().event;
        assert!(
            (
                begin.session_word(),
                begin.entry_mechanism(),
                begin.capture()
            ) != (returned.session, returned.mechanism, returned.capture),
            "{shape}: the twin models a return rewrite, not equality-by-copy"
        );
        if shape == "absent-session" {
            assert_eq!((begin.session_word(), returned.session), (0, SESSION_NONE));
        }
        let bootstrap = scene.bootstrap(proof, 0);
        let sealed = scene.seal(&bootstrap);
        assert!(
            sealed.is_ok(),
            "{name} {shape}: the claim names its own BEGIN: {:?}",
            sealed.err().map(|failure| failure.gap)
        );
    }
}
