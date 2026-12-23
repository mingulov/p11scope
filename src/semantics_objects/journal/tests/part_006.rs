
#[test]
fn object_journal_retained_cursor_discard_audit() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // One malformed record in a real collection refuses the seal and
    // voids the tick's staged inputs.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let fault = ScriptedFaultCell::steady(7);
    let collection =
        scene.collect_records(vec![begin.to_vec(), vec![0u8; 100], end.to_vec()], &fault);
    assert_eq!(collection.malformed_delta, 1);
    assert_eq!((collection.ingested, collection.ordinary), (2, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    // Resumption names the void fence: vacuous at the fence waits,
    // and new history above it seals under the fresh birth.
    let fence = scene.adapter.stream.consumed_through;
    assert_eq!(fence, 2);
    let resume = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let clean = JournalCollection {
        malformed_delta: 0,
        ..collection
    };
    let waiting = scene
        .seal_collected(&resume, &clean)
        .expect_err("empty resumption waits");
    assert_eq!(waiting.gap, JournalGap::BoundNotReady);
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let again = begin_bytes(1, 2, create, 0);
    let collection = scene.collect_records(
        vec![
            again.to_vec(),
            end_bytes(&again, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
        ],
        &fault,
    );
    assert_eq!(collection.malformed_delta, 0);
    let success = scene
        .seal_collected(&resume, &collection)
        .expect("resumption seals above the fence");
    assert_eq!(success.prefix.birth_cut(), fence);
    assert_eq!(success.prefix.bootstrap_cut(), Some(fence + 1));
    assert_eq!(success.prefix.settled().len(), 1);

    // A fault change across the tick refuses and voids, through the
    // same collection evidence.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let fault = ScriptedFaultCell::sequence(vec![7, 8]);
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    assert_eq!((collection.fault_before, collection.fault_after), (7, 8));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("changed fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultChanged);

    // An unreadable fault stages nothing and refuses; a saturated
    // fault stops the adapter permanently.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let fault = ScriptedFaultCell::failing();
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    assert_eq!((collection.ingested, collection.ordinary), (0, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("unreadable fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultUnreadable);
    let fault = ScriptedFaultCell::sequence(vec![u64::MAX]);
    let collection = scene.collect_records(vec![begin.to_vec()], &fault);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("saturated fault refuses");
    assert_eq!(failure.gap, JournalGap::FaultSaturated);
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::Stopped)
    );

    // A clean mixed collection counts every form and seals.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    let fault = ScriptedFaultCell::steady(7);
    let collection = scene.collect_records(
        vec![
            begin.to_vec(),
            crate::events::event_bytes(&pad),
            end.to_vec(),
        ],
        &fault,
    );
    assert_eq!((collection.ingested, collection.ordinary), (2, 1));
    assert_eq!(collection.malformed_delta, 0);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene
        .seal_collected(&bootstrap, &collection)
        .expect("clean mixed tick seals");
    assert!(has_effect(&success.effects, "created"));
}

#[test]
fn object_journal_pending_and_floor_capacity() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // The 4,097th open call at the 4,096 policy bound records its
    // refusal; a corroborated synchronous return bounds it and the
    // seal clears the refusal without a bootstrap refusal.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(4_097);
    let create = function_id("C_CreateObject");
    for sequence in 1..=4_096u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    let refused = begin_bytes(1, 4_097, create, 0);
    assert_eq!(
        scene.ingest(&refused),
        JournalDisposition::BeginRefusedCapacity
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene.seal(&bootstrap).expect_err("unbounded refusal waits");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.ingest_ordinary(ordinary_for(&refused, 0)),
        JournalDisposition::ReturnObserved
    );
    let mut pad = ordinary_for(&refused, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("bounded refusal seals");
    // The held opens pin below the floors, so the seal continues
    // without claiming new authority; the 4,098 bound lives in the
    // model's floor, and the staged refusal is disposed.
    assert_eq!(success.prefix.birth_cut(), 0);
    assert_eq!(success.prefix.bootstrap_cut(), None);
    assert_eq!(success.prefix.open_keys().len(), 4_096);
    assert!(scene.adapter.staged.refused.is_empty());

    // Small injected bounds refuse overflow exactly: two opens, two
    // refusals, then the third refusal overflows and taints.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    for sequence in 1..=2u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    for sequence in 3..=4u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginRefusedCapacity
        );
    }
    let begin = begin_bytes(1, 5, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::RefusedOverflow)
    );
    let admitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&admitted),
        Err(AttestationRefusal::ImageTainted)
    );

    // The 16,449th thread at the 16,448 policy floor bound refuses
    // with the image tainted; seals are refused before any model
    // input for the overflow. Batches seal and prune so only floors
    // accumulate.
    let mut scene = Scene::new(image_default());
    // H3 admits each call before its batch seals; conversions
    // consume as they go (one in-flight admission stays ahead).
    let proof = scene.attest();
    let bootstrap = scene.bootstrap(proof, 0);
    for batch in 0..64u64 {
        for thread in 1..=256u64 {
            scene.attest();
            let ticket = batch * 256 + thread;
            let begin = begin_bytes(ticket, 1, create, 0);
            assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
            scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        }
        scene.seal(&bootstrap).expect("batch seal prunes");
    }
    for thread in 16_384 + 1..=16_448u64 {
        scene.attest();
        let begin = begin_bytes(thread, 1, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    scene.seal(&bootstrap).expect("final batch seals");
    let begin = begin_bytes(16_449, 1, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let failure = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("tainted image never seals");
    assert_eq!(failure.gap, JournalGap::ImageTainted);

    // The domain-key table refuses past its injected bound.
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
    scene.attest();
    let mut other = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    });
    assert_eq!(
        scene.adapter.attest_key(&other.admit()),
        Err(AttestationRefusal::KeysExhausted)
    );
}

/// v080 joint-wedge (c): a refused-overflow taint evidences its
/// pressure window (fenced), so the next void past it lifts the
/// image and the lane resumes; budgets resume per pass, only
/// genuine contradictions stay unfenced. Production shape
/// (probe-pub1): Capacity storm -> taint -> ImageTainted x75 with
/// no recovery (4/36 signs). RED before the fix: the taint
/// carries no fence (unfenced) and no void lifts it. Twins
/// (green): disposed-raw and unminted-S1Only-subject taints stay
/// unfenced (unknown effects, pinned beside the lift cells).
#[test]
fn object_journal_refused_overflow_taint_lifts_after_void() {
    // Small injected bounds: two opens, two refusals, then the
    // third refusal overflows and taints (mirrors the capacity
    // cell above).
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 2,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let create = function_id("C_CreateObject");
    for sequence in 1..=2u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    for sequence in 3..=4u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginRefusedCapacity
        );
    }
    let begin = begin_bytes(1, 5, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::RefusedOverflow)
    );
    let image = (COOKIE, EXEC);
    assert!(scene.adapter.is_tainted(image), "the overflow taints");
    assert!(
        matches!(scene.adapter.taint_evidence_for_test(image), Some(Some(_))),
        "a budget trip evidences its window, never permanent"
    );
    // A void past the trip lifts the image; the lane resumes.
    let frontier = scene.adapter.stream.consumed_through;
    *scene.adapter.stream.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(
        scene.adapter.lift_fenced_image_taint(image),
        "the next void past the trip lifts the budget taint"
    );
    assert!(!scene.adapter.is_tainted(image));
    let begin = begin_bytes(1, 6, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::BeginAdmitted,
        "the lifted image ingests again"
    );
}

/// v080 joint-wedge (c) twin: both floor-exhaustion taints (the
/// thread-floor map and the physical-return-floor map) evidence
/// their pressure window too — the second fires when a thread ID
/// recycles under a new process (same TID, new PID). Each lifts
/// on the next void past its trip. RED before the fix alongside
/// the overflow cell above.
#[test]
fn object_journal_floor_exhausted_taints_lift_after_void() {
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 8,
            thread_floors: 2,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    for (thread, sequence) in [(1u64, 1u64), (2, 1)] {
        let begin = begin_bytes(thread, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
    // A third thread ID exhausts the thread-floor map (site one).
    let begin = begin_bytes(3, 1, create, 0);
    assert_eq!(
        scene.ingest(&begin),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    assert!(scene.adapter.is_tainted(image), "the trip taints");
    assert!(
        matches!(scene.adapter.taint_evidence_for_test(image), Some(Some(_))),
        "the thread-floor trip evidences its window"
    );
    let frontier = scene.adapter.stream.consumed_through;
    *scene.adapter.stream.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(
        scene.adapter.lift_fenced_image_taint(image),
        "the void past the trip lifts the taint"
    );
    assert!(!scene.adapter.is_tainted(image));
    // The same TID under a new PID misses only the physical map
    // (site two): patch the pid word, keep the thread word.
    let mut recycled = begin_bytes(1, 9, create, 0);
    put_u64(&mut recycled, 24, 0x0BAD_F00D_0000_0001);
    assert_eq!(
        scene.ingest(&recycled),
        JournalDisposition::Contradiction(JournalContradiction::FloorExhausted)
    );
    assert!(
        scene.adapter.is_tainted(image),
        "the physical-floor trip taints"
    );
    assert!(
        matches!(scene.adapter.taint_evidence_for_test(image), Some(Some(_))),
        "the physical-floor trip evidences its window"
    );
    let frontier = scene.adapter.stream.consumed_through;
    *scene.adapter.stream.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(
        scene.adapter.lift_fenced_image_taint(image),
        "the void past the second trip lifts again"
    );
    assert!(!scene.adapter.is_tainted(image));
}

#[test]
fn object_journal_neutral_s1_calls_close_prefix() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A neutral call holds the settlement watermark exactly like an
    // object call: the completed creation below it applies only once
    // the neutral call closes, and the neutral call itself contributes
    // no object effect.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.attest_function("C_Sign");
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    let neutral = begin_bytes(1, 1, sign, 0);
    scene.ingest(&neutral);
    let begin = begin_bytes(1, 2, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let held = scene.seal(&bootstrap).expect("neutral-open prefix seals");
    assert_eq!(held.prefix.settled().len(), 2);
    assert_eq!(held.prefix.open_keys().len(), 1);
    assert!(!has_effect(&held.effects, "created"));
    assert!(scene.model.project().objects.is_empty());
    scene.ingest(&end_bytes_absent(&neutral, 0, ENTRY_NS + 60));
    let success = scene.seal(&bootstrap).expect("closed prefix seals");
    assert!(has_effect(&success.effects, "created"));
    // Each terminal converts once: the held creation completes
    // without a duplicate-completion gap on the second seal.
    assert!(
        !success.effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: super::ObjectGap::DuplicateCompletion
            }
        )),
        "no duplicate completion"
    );
    assert!(success.prefix.open_keys().is_empty());
    assert_eq!(scene.model.project().objects.len(), 1);
}

#[test]
fn object_journal_sequence_scope_frontier() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A delayed first route retains its original BEGIN cut.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let mut pad = ordinary_for(&begin, 0);
    pad.slot = 99;
    scene.ingest_ordinary(pad);
    scene.ingest_ordinary(pad);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    assert_eq!(scene.adapter.stream.consumed_through, 4);
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("delayed seal passes");
    assert_eq!(success.prefix.settled()[0].begin_cut, 1);

    // One pending lease: re-sealing the same frontier waits for new
    // history instead of settling nothing, and a converted call never
    // re-mints on a later seal.
    let second = scene.seal(&bootstrap).expect_err("repeat seal waits");
    assert_eq!(second.gap, JournalGap::BoundNotReady);
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 70));
    let third = scene.seal(&bootstrap).expect("later seal passes");
    assert_eq!(third.prefix.settled().len(), 1);
    assert_eq!(third.prefix.settled()[0].begin_cut, 5);

    // Settlement releases the lease: after a pruning seal the same
    // small table admits new calls instead of refusing capacity.
    let mut scene = Scene::new_with_limits(
        image_default(),
        JournalLimits {
            open_calls: 2,
            thread_floors: 8,
            refused_begins: 8,
            domain_keys: 4,
            image_sightings: 8,
        },
    );
    let proof = scene.attest_calls(2);
    for sequence in 1..=2u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    }
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pruning seal passes");
    for sequence in 3..=4u64 {
        let begin = begin_bytes(1, sequence, create, 0);
        assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    }
}

/// Frozen closure census: every catalog ordinal pins its class.
/// Any H2 acceptance change, catalog renumbering, or classification
/// edit breaks this test and requires an explicit amendment — never
/// a silent default.
#[test]
fn object_journal_closure_census_is_frozen() {
    // Explicit lists are well-formed: distinct, inventoried, not
    // modeled, disjoint, and classified as labeled.
    for list in [
        NEGATIVE_ONLY_FUNCTIONS.as_slice(),
        PROVED_IRRELEVANT_FUNCTIONS.as_slice(),
    ] {
        let mut sorted = list.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), list.len(), "duplicate in {list:?}");
        for name in list {
            assert!(
                crate::kinds::descriptor(name).is_some(),
                "{name} not in inventory"
            );
        }
    }
    for name in NEGATIVE_ONLY_FUNCTIONS {
        assert!(
            !PROVED_IRRELEVANT_FUNCTIONS.contains(&name),
            "{name} in both lists"
        );
    }
    // (ordinal, name, class) for every non-modeled function.
    // P4: ordinal 0 (C_Initialize) left this
    // table for the modeled set as lifecycle::CRYPTOKI_INITIALIZE.
    // KEM (92/93) left this table when packet 6.07c modeled it.
    let pinned: [(u32, &str, EndpointClass); 25] = [
        (2, "C_GetInfo", EndpointClass::ProvedIrrelevant),
        (3, "C_GetFunctionList", EndpointClass::ProvedIrrelevant),
        (4, "C_GetSlotList", EndpointClass::ProvedIrrelevant),
        (5, "C_GetSlotInfo", EndpointClass::ProvedIrrelevant),
        (6, "C_GetTokenInfo", EndpointClass::ProvedIrrelevant),
        (7, "C_GetMechanismList", EndpointClass::ProvedIrrelevant),
        (8, "C_GetMechanismInfo", EndpointClass::ProvedIrrelevant),
        (9, "C_InitToken", EndpointClass::NegativeOnlyAffecting),
        (10, "C_InitPIN", EndpointClass::ProvedIrrelevant),
        (11, "C_SetPIN", EndpointClass::ProvedIrrelevant),
        (15, "C_GetSessionInfo", EndpointClass::ProvedIrrelevant),
        (16, "C_GetOperationState", EndpointClass::ProvedIrrelevant),
        (63, "C_SeedRandom", EndpointClass::ProvedIrrelevant),
        (64, "C_GenerateRandom", EndpointClass::ProvedIrrelevant),
        (65, "C_GetFunctionStatus", EndpointClass::ProvedIrrelevant),
        (66, "C_CancelFunction", EndpointClass::ProvedIrrelevant),
        (67, "C_WaitForSlotEvent", EndpointClass::ProvedIrrelevant),
        (68, "C_GetInterfaceList", EndpointClass::ProvedIrrelevant),
        (69, "C_GetInterface", EndpointClass::ProvedIrrelevant),
        (
            98,
            "C_GetSessionValidationFlags",
            EndpointClass::ProvedIrrelevant,
        ),
        (99, "C_AsyncComplete", EndpointClass::NegativeOnlyAffecting),
        (100, "C_AsyncGetID", EndpointClass::NegativeOnlyAffecting),
        (101, "C_AsyncJoin", EndpointClass::NegativeOnlyAffecting),
        (
            102,
            "C_WrapKeyAuthenticated",
            EndpointClass::NegativeOnlyAffecting,
        ),
        (
            103,
            "C_UnwrapKeyAuthenticated",
            EndpointClass::NegativeOnlyAffecting,
        ),
    ];
    for (ordinal, name, class) in pinned {
        assert_eq!(
            pkcs11_module::function_name(ordinal as usize),
            Some(name),
            "catalog renumbered at {ordinal}"
        );
        assert!(
            !crate::semantics_objects::state::is_modeled_function(ordinal),
            "{name} became modeled"
        );
        assert_eq!(endpoint_class(ordinal), Some(class), "{name}");
    }
    // Everything else named is modeled; the census totals pin the
    // split so no function hides in the default arm.
    let mut modeled = 0u32;
    for ordinal in 0..104u32 {
        if pinned.iter().any(|entry| entry.0 == ordinal) {
            continue;
        }
        assert_eq!(
            endpoint_class(ordinal),
            Some(EndpointClass::ModeledAffecting),
            "ordinal {ordinal} left the modeled set"
        );
        modeled += 1;
    }
    assert_eq!(modeled, 79, "modeled census moved");
    // Catalog gap sentinel: ordinal 104 is unnamed today. Filling it
    // must amend this census; until then it is refused, and so is
    // everything beyond the descriptor table.
    assert_eq!(pkcs11_module::function_name(104), None);
    assert_eq!(endpoint_class(104), None);
    assert_eq!(endpoint_class(105), None);
    assert_eq!(endpoint_class(106), None);
    assert_eq!(endpoint_class(u32::MAX), None);
}

#[test]
fn object_journal_negative_only_invocation_invalidates() {
    use p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_NO_END;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    // A linked negative-only endpoint permits the pre-invocation
    // positive twin: healthy history seals before it is ever invoked.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("pre-invocation twin seals");
    // Its actual invocation arrives as the frozen valid NO_END signal
    // and invalidates the possibly affected incarnation before any
    // user effect can be proven: staged entries are disposed,
    // attestation refuses, and no later seal proves.
    // P4: C_Initialize is modeled now; C_InitToken (explicitly
    // still negative-only) carries the invocation exemplar.
    let init = function_id("C_InitToken");
    let invoked = begin_bytes(1, 2, init, JOURNAL_BEGIN_NO_END);
    assert_eq!(
        scene.ingest(&invoked),
        JournalDisposition::NegativeOnlyInvalidated
    );
    assert!(scene.adapter.staged.open.is_empty());
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("invoked incarnation never seals");
    assert_eq!(refused.gap, JournalGap::ImageTainted);
    // Sealed history stays: the pre-invocation creation is retained.
    assert_eq!(scene.model.project().objects.len(), 1);

    // A negative-only invocation promising an END violates the frozen
    // NO_END entry rule: contradiction, not a signal. KEM used to be
    // the control here; it is modeled now, so the still-negative
    // authenticated wrap carries the control.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let auth_wrap = function_id("C_WrapKeyAuthenticated");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, auth_wrap, 0)),
        JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint)
    );
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn object_journal_irrelevant_begin_contradicts_table() {
    // The producer never journals proved-irrelevant functions: a BEGIN
    // naming one contradicts the frozen table and taints the image
    // before any key state advances.
    let mut scene = Scene::new(image_default());
    scene.attest();
    let info = function_id("C_GetInfo");
    assert_eq!(
        scene.ingest(&begin_bytes(1, 1, info, 0)),
        JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint)
    );
    assert!(scene.adapter.staged.open.is_empty());
    assert!(!scene.adapter.thread_order.floors.contains_key(&1));
    let readmitted = scene.fixture.admit();
    assert_eq!(
        scene.adapter.attest_key(&readmitted),
        Err(AttestationRefusal::ImageTainted)
    );
}

#[test]
fn object_journal_neutral_operation_history() {
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_ACCESS, OBJECT_ACTION_CREATE, OBJECT_ACTION_DESTROY, OBJECT_ACTION_GET,
    };

    // Nonempty create/Get/Sign/Verify and message histories ingest
    // through the frozen endpoint table and seal healthy: settled
    // calls keep S1 payload order with no invented references, and
    // only the creation establishes an object.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    for name in [
        "C_GetAttributeValue",
        "C_SignInit",
        "C_Sign",
        "C_VerifyInit",
        "C_Verify",
        "C_SignMessage",
        "C_DestroyObject",
    ] {
        scene.attest_function(name);
    }
    let create = function_id("C_CreateObject");
    let getattr = function_id("C_GetAttributeValue");
    let sign_init = function_id("C_SignInit");
    let sign = function_id("C_Sign");
    let verify_init = function_id("C_VerifyInit");
    let verify = function_id("C_Verify");
    let sign_message = function_id("C_SignMessage");
    let destroy = function_id("C_DestroyObject");
    // (function, tail action): row calls carry their action, rowless
    // neutrals ride the absent-tail path.
    let history = [
        (create, Some(OBJECT_ACTION_CREATE)),
        (getattr, Some(OBJECT_ACTION_GET)),
        (sign_init, Some(OBJECT_ACTION_ACCESS)),
        (sign, None),
        (verify_init, Some(OBJECT_ACTION_ACCESS)),
        (verify, None),
        (sign_message, None),
        (destroy, Some(OBJECT_ACTION_DESTROY)),
    ];
    let mut sequence = 0u64;
    let mut begin_cuts = Vec::new();
    for (function, action) in history {
        sequence += 1;
        let mut begin = begin_bytes(1, sequence, function, 0);
        // Row calls with input positions carry a non-absent input
        // status. Every input names the created handle, so the whole
        // history grounds on one proven key.
        if function == getattr
            || function == sign_init
            || function == verify_init
            || function == destroy
        {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        scene.ingest(&begin);
        begin_cuts.push(scene.adapter.stream.consumed_through);
        let end = match action {
            Some(action) => end_bytes(&begin, action, 0, ENTRY_NS + 50),
            None => end_bytes_absent(&begin, 0, ENTRY_NS + 50),
        };
        assert_eq!(scene.ingest(&end), JournalDisposition::EndStaged);
    }
    let bootstrap = scene.bootstrap(proof, 0);
    let success = scene.seal(&bootstrap).expect("neutral history seals");
    let settled = success.prefix.settled();
    assert_eq!(settled.len(), history.len());
    assert!(success.prefix.open_keys().is_empty());
    for (summary, ((function, _), cut)) in settled.iter().zip(history.iter().zip(begin_cuts.iter()))
    {
        assert_eq!(summary.function, *function);
        assert_eq!(summary.begin_cut, *cut);
        assert!(!summary.abandoned);
    }
    let mut tickets: Vec<_> = settled.iter().map(|summary| summary.ticket).collect();
    tickets.sort();
    tickets.dedup();
    assert_eq!(tickets.len(), history.len(), "one ticket per call");
    let objects = &scene.model.project().objects;
    assert_eq!(objects.len(), 1);
    assert_eq!(
        objects[0].lifetime,
        crate::semantics_objects::Lifetime::Destroyed
    );
}
