
#[test]
fn object_journal_unknown_staged_entries_barrier_every_domain() {
    // C4: a staged BEGIN of a process nobody can name is not silently
    // excluded: it barriers every seal past it, and only a void (which
    // drops it explicitly) recovers the domain.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange = begin_bytes_image(2, 1, create, 0, (NAMELESS, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unknown staged entries barrier");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    // A void drops the unknown history explicitly; the domain then
    // resumes above the fence with genuinely new history.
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
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&resume, 8).expect("post-void history seals");
}

/// The record of another known process bars nobody: its call may still run.
/// Once the call is over and no history took it, the next seal drops it. The
/// process may begin a history behind it only if the call cannot go on.
#[test]
fn a_record_of_another_process_bars_nobody_and_goes_when_its_call_is_over() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
    };
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let other = (COOKIE + 9, EXEC);
    for (reason, comes_back) in [
        (JOURNAL_REASON_EXEC_EXIT, true),
        (JOURNAL_REASON_ENTRY_COLLISION, false),
    ] {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&begin_bytes_image(2, 1, create, 0, other));
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        scene.seal(&bootstrap).expect("a running call bars nobody");
        assert!(!scene.adapter.image_refused(other), "its call still runs");
        assert_eq!(scene.adapter.staged.open.len(), 1, "its record stays");

        scene.ingest(&abandon_bytes(2, 1, reason, other));
        let next = begin_bytes(1, 2, create, 0);
        scene.ingest(&next);
        scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
        scene.attest();
        scene.seal(&bootstrap).expect("nor does an abandoned one");
        assert!(scene.adapter.image_refused(other));
        assert!(scene.adapter.staged.open.is_empty(), "the record is gone");
        let told = scene.adapter.take_left_over();
        assert_eq!(told, if comes_back { vec![other] } else { vec![] }, "{reason}");
        // The owner of the bindings accepts the process now.
        scene.adapter.untaint_shed_image(other);
        let mut fixture = AttestationFixture::new(ImageIdentity {
            task_cookie: other.0,
            exec_id: other.1,
        });
        let begins = scene.adapter.attest_key(&fixture.admit());
        let refused = begins.err();
        let wanted = (!comes_back).then_some(AttestationRefusal::ImageTainted);
        assert_eq!(refused, wanted, "{reason}");
    }
}

#[test]
fn object_journal_unadmitted_shape_barriers_multi_key_seal() {
    // C4: with two live keys on one image, a staged call no admission
    // authority names barriers the seal; it is neither converted nor
    // silently skipped.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    const OTHER_SESSION: u64 = 0x2222_2222_2222_2222;
    const STRAY_SESSION: u64 = 0x3333_3333_3333_3333;
    let mut scene = Scene::new(image_default());
    let proof_a = scene.attest();
    let mut other = AttestationFixture::new(image_default());
    scene
        .adapter
        .attest_key(&other.admit_session(OTHER_SESSION))
        .expect("second key attests");
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    let mut stray = begin_bytes(2, 1, create, 0);
    put_u64(&mut stray, 80, STRAY_SESSION);
    scene.ingest(&stray);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    scene.ingest(&end_bytes(&stray, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let bootstrap_a = scene.bootstrap(proof_a, 0);
    let blocked = scene
        .seal(&bootstrap_a)
        .expect_err("unadmitted shape barriers");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
}

#[test]
fn a_later_library_begins_behind_what_the_first_one_sealed() {
    // The calls that were sealed for the first library are settled: what
    // the second one did up to there was told without a key. Its history
    // begins behind that point and never before it.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let sealed = scene.adapter.stream.consumed_through;
    let mut other = AttestationFixture::new(image_default());
    let second = scene.adapter.attest_key(&other.admit()).expect("a key");
    assert_ne!(second.key, proof.key);
    let generation = scene.closure_generation();
    let begins = |cut| {
        let grant =
            SessionBirthGrant::scripted(second, BirthKind::AttachObserved, cut, generation);
        BootstrapReceipt::attest(&scene.adapter, &grant).err()
    };
    assert_eq!(begins(sealed - 1), Some(BirthRefusal::BelowVoidFence));
    assert_eq!(begins(sealed), None);
}

#[test]
fn fenced_sibling_allows_post_void_rebirth() {
    // A void wipes every staged claim, so a converted sibling whose
    // conversion is entirely fenced holds nothing left to
    // re-examine: a new key for the image binds and births above
    // the fence, so later births
    // still succeed after a fault/break/H3 void.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // H3-loss void: fences every key and wipes staged proof without
    // invalidating the stream.
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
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
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.stream.consumed_through;
    let state = scene.adapter.domains.keys.get(&proof.key).expect("fenced key");
    assert!(state.void_fence > 0);
    assert!(
        state.sealed_through <= state.void_fence,
        "the sibling conversion is entirely fenced"
    );
    let mut other = AttestationFixture::new(image_default());
    let rebind = scene
        .adapter
        .attest_key(&other.admit())
        .expect("fenced sibling rebirths");
    assert_ne!(rebind.key, proof.key);
    let grant = SessionBirthGrant::scripted(
        rebind,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    BootstrapReceipt::attest(&scene.adapter, &grant).expect("rebirth births above the fence");
}

#[test]
fn ended_unfenced_sibling_does_not_block_a_fresh_binding() {
    // The rebirth guard gates on liveness first: an ended sibling
    // holds no live conversion to re-examine, so a fresh binding
    // for the same image binds, even with void_fence == 0.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    // End the sibling without any void: dead, registered, fenceless.
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("sealed key")
        .era_ended = true;
    scene.adapter.domains.note_ended_mark(proof.key);
    {
        let state = scene.adapter.domains.keys.get(&proof.key).expect("ended key");
        assert!(state.era_ended, "the sibling ended");
        assert_eq!(state.void_fence, 0, "no void ever fenced it");
        assert!(state.model_registered, "it converted before it ended");
    }
    assert!(
        !scene.adapter.key_is_live(proof.key),
        "an ended key is not live"
    );
    let mut other = AttestationFixture::new(image_default());
    let rebind = scene
        .adapter
        .attest_key(&other.admit())
        .expect("a fresh binding binds beside an ended unfenced sibling");
    assert_ne!(rebind.key, proof.key, "the fresh binding names a new key");
}

#[test]
fn a_new_key_begins_behind_a_reconverted_sibling() {
    // Twin of the post-void rebirth above: once the fenced sibling
    // converts fresh history above its fence, a further new key
    // begins behind that history, not at the fence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("sole key seals");
    let x_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let shed_begin = begin_bytes_image(9, 9, create, 0, (x_image.task_cookie, x_image.exec_id));
    scene.ingest_ordinary(ordinary_for(&shed_begin, 0));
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
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("H3 loss voids");
    let fence = scene.adapter.stream.consumed_through;
    // The void cleared admission claims: re-attest for the new history.
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    scene.ingest(&next);
    scene.ingest(&end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    scene.seal_at(&resume, 7).expect("post-void history seals");
    let state = scene.adapter.domains.keys.get(&proof.key).expect("reconverted key");
    assert!(
        state.sealed_through > state.void_fence,
        "the sibling converts above its fence again"
    );
    let sealed = state.sealed_through;
    let mut other = AttestationFixture::new(image_default());
    let second = scene.adapter.attest_key(&other.admit()).expect("a key");
    assert_eq!(scene.adapter.key_resume_fence(second.key), sealed);
}

#[test]
fn a_new_key_begins_behind_the_scoped_fence_of_a_sibling() {
    // A watchdog scoped void wipes only its slice (the global cut stays
    // put). What it wiped lies up to the fence of the sibling, so a new
    // key begins behind that fence.
    use super::joint_driver::JointVoidScope;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let sign = function_id("C_Sign");
    // Sight the image as pre-existing before the key binds, so the
    // attach-observed birth below carries pre-cut history.
    let shape = begin_bytes(1, 1, create, 0);
    let mut affecting = ordinary_for(&shape, 0);
    affecting.slot = 99;
    affecting.target_function = sign;
    harness.ingest_ordinary(affecting);
    let proof = harness.attest();
    let begin = begin_bytes(1, 1, create, 0);
    harness.ingest(&begin);
    harness.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let birth = BootstrapReceipt::attest(
        harness.owner.adapter(),
        &SessionBirthGrant::scripted(
            proof,
            BirthKind::AttachObserved,
            1,
            harness.closure_generation(),
        ),
    )
    .expect("pre-existing image births as attach-observed");
    harness.seal_empty(&birth).expect("healthy receipt seals");
    {
        let state = harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("sealed key");
        assert!(state.model_registered, "the sibling converted");
        assert!(state.sealed_through > 0, "the sibling sealed");
        assert_eq!(
            harness.owner.adapter().voided_through_for_test(),
            0,
            "nothing voided before the scoped break"
        );
    }
    // An unbound barrier the scoped void sheds.
    let barrier_image = (NAMELESS, EXEC + 2);
    let barrier = begin_bytes_image(1, 9, create, 0, barrier_image);
    harness.ingest(&barrier);
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound BEGIN bars seals before the void"
    );
    // Direct fixture ingests mark the stream broken; the watchdog
    // scenario models a linked lane with its stream position
    // intact, so clear the flag before the scoped break.
    harness.owner.adapter_mut().stream.stream_broken = false;
    let key = proof.key;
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
    let fence = {
        let state = harness
            .owner
            .adapter()
            .domains.keys
            .get(&proof.key)
            .expect("fenced key");
        assert!(state.void_fence > 0, "the scoped void fences the key");
        assert!(
            state.sealed_through <= state.void_fence,
            "the sibling conversion is entirely fenced"
        );
        assert!(state.model_registered, "the fence keeps the registration");
        assert_eq!(
            harness.owner.adapter().voided_through_for_test(),
            0,
            "the global void cut stays put across the scoped void"
        );
        state.void_fence
    };
    let mut other = AttestationFixture::new(image_default());
    let adapter = harness.owner.adapter_mut();
    let second = adapter.attest_key(&other.admit()).expect("a key");
    assert_eq!(adapter.key_resume_fence(second.key), fence);
}

#[test]
fn object_journal_sole_key_requires_admission_claim() {
    // Carryover 4: a sole KNOWN key does not prove a sole provider
    // instance. Staged calls convert only under an admission claim
    // — even with no sibling keys. An unclaimed staged call waits;
    // its H3 admission then lets the seal convert it.
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    scene.ingest(&begin_bytes(1, 1, create, 0));
    scene.ingest(&begin_bytes(1, 2, create, 0));
    let bootstrap = scene.bootstrap(proof, 0);
    let blocked = scene
        .seal(&bootstrap)
        .expect_err("unclaimed staged call waits");
    assert_eq!(blocked.gap, JournalGap::BoundNotReady);
    scene.attest();
    let success = scene.seal(&bootstrap).expect("claimed calls seal");
    assert_eq!(success.prefix.settled().len(), 2);
}

#[test]
fn object_journal_collection_binds_drain_session() {
    // C2: the drain↔domain association mints from the SESSION's own
    // producers (its retained EVENTS domain plus an admission its
    // authority minted) — a presented drain is checked, never
    // trusted. A foreign drain presented FIRST, with no setup at
    // all, refuses and consumes nothing (no association covers
    // it); the Session-minted grant then binds; the bound Session
    // drain collects and seals; a foreign drain presented after
    // still refuses. Binding an unattested domain, or rebinding a
    // bound one to a rotated identity, refuses loudly.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let bootstrap = scene.bootstrap(proof, 0);
    // FOREIGN FIRST with no setup at all: EVENTS 9 presented before
    // any grant mints refuses and consumes nothing.
    let foreign = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    assert_eq!(refused.drain_domain, 9);
    assert_eq!(scene.adapter.stream.consumed_through, 0);
    // Its audit refuses the seal without voiding staged proof.
    let mut source = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(0));
    let audit = JournalAuditReceipt::collect(&refused, &mut source, scene.closure_generation());
    let frontier = scene.adapter.consumed_frontier();
    let fresh = SessionBirthEvidence::scripted_for_receipt(&bootstrap);
    let failure = scene
        .seal_explicit(&audit, &bootstrap, frontier, fresh)
        .expect_err("first-presented foreign drain refuses");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert!(
        !failure.affects_domain(bootstrap.domain()),
        "foreign drain refusal has no loss authority"
    );
    // Session authority mints the association from its retained
    // EVENTS domain (7) plus the admission: the grant carries the
    // producers' identities, and binding it is idempotent.
    let grant = scene.mint_drain_grant();
    assert_eq!(grant.domain_tag(), proof.key.domain_tag);
    assert_eq!(grant.events_id(), 7);
    scene.bind_session_drain();
    scene.bind_session_drain();
    // THE SESSION DRAIN collects and seals.
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let collection = scene.collect_records(vec![begin.to_vec(), end.to_vec()], &fault);
    assert_eq!(collection.drain_domain, 7);
    scene
        .seal_collected(&bootstrap, &collection)
        .expect("own drain seals");
    // FOREIGN AFTER: still refuses and consumes nothing.
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(vec![foreign.to_vec()], 1),
        9,
    );
    let refused = scene
        .adapter
        .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!((refused.ingested, refused.ordinary), (0, 0));
    assert_eq!(scene.adapter.stream.consumed_through, 2);
    // Bind discipline: an unattested domain binds nothing, and a
    // bound domain never rebinds to a rotated EVENTS identity
    // (another Session incarnation's retained domain).
    let mut stranger = Scene::new(image_default());
    let grant = stranger.mint_drain_grant();
    assert_eq!(
        stranger.adapter.bind_session_drain(&grant),
        Err(DrainBindRefusal::DomainUnattested)
    );
    stranger.attest();
    stranger.bind_session_drain();
    let rotated_producers = crate::attach::SessionDrainProducers::test_pair(
        stranger.fixture.domain(),
        crate::events::EventsDomain::test_standin(13),
    );
    let rotated = SessionDrainGrant::observe(&rotated_producers, &stranger.fixture.admit())
        .expect("the stranger's own admission mints");
    assert_eq!(
        stranger.adapter.bind_session_drain(&rotated),
        Err(DrainBindRefusal::DrainConflict)
    );
}

#[test]
fn object_journal_drain_grant_refuses_spliced_foreign_pair() {
    // C2: the grant mints through the Session retaining BOTH the
    // native and EVENTS identities: one Session's producers paired
    // with another Session's admission refuse at mint — BEFORE any
    // valid binding exists, with no assumed-correct setup on the
    // foreign-first path. Each Session's own pair still mints.
    let mut scene_a = Scene::new(image_default());
    let mut scene_b = Scene::new(image_default());
    scene_b.retained_events = crate::events::EventsDomain::test_standin(11);
    let proof_a = scene_a.attest();
    let proof_b = scene_b.attest();
    assert_ne!(
        proof_a.key.domain_tag, proof_b.key.domain_tag,
        "scenes own distinct native domains"
    );
    let admitted_a = scene_a.fixture.admit();
    let admitted_b = scene_b.fixture.admit();
    let producers_a = scene_a.producers();
    let producers_b = scene_b.producers();
    assert_eq!(producers_a.events_id(), 7);
    assert_eq!(producers_b.events_id(), 11);
    // SPLICED FOREIGN FIRST in both directions: neither adapter
    // holds a binding yet, and the mint still refuses.
    assert_eq!(
        SessionDrainGrant::observe(&producers_b, &admitted_a),
        Err(DrainMintRefusal::ForeignAdmission)
    );
    assert_eq!(
        SessionDrainGrant::observe(&producers_a, &admitted_b),
        Err(DrainMintRefusal::ForeignAdmission)
    );
    // Each Session's own pair mints and binds.
    scene_a.bind_session_drain();
    scene_b.bind_session_drain();
}

#[test]
fn object_journal_h3_disposition_requires_complete_disposition() {
    // C5: H3 disposition is minted from the finalizer's complete
    // state, never a maximum token. Staged positions certify only
    // their batch's maximum; route-waiting, unpublished and shed
    // positions ride along explicitly; negatives and exhaustion
    // dispose as loss; and the seal enforces coverage in H0's own
    // position space.
    use crate::inventory_semantics::LaneNegative;

    let genesis = H3DispositionEvidence::genesis();
    // A later joined outcome while earlier routing pends: the
    // batch maximum is 2 but position 1 is undisposed. The
    // evidence carries both facts; it never claims 2 disposed.
    let evidence = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        Some(1),
        None,
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        evidence,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: Some(1),
        }
    ));
    // The maximum is monotone over previous evidence; the pending
    // floor is always the current one.
    let next = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(1), Some(3)],
        None,
        None,
        None,
        false,
        &evidence,
        0,
    );
    assert!(matches!(
        next,
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: None,
        }
    ));
    // Shed positions never certify: the minimum shed is a loss
    // barrier, even above the staged maximum.
    let shed = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(4)],
        None,
        Some(9),
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        shed,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
    // An unpositioned staged outcome means the H0 allocator is
    // exhausted: permanent, not a waitable gap.
    let dead = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(4), None],
        None,
        None,
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(dead, H3DispositionEvidence::Exhausted));
    // Staged negatives are loss barriers; a refused collection
    // disposes nothing.
    for (negatives, barrier) in [
        (vec![LaneNegative::CutBarrier { ordinal: 5 }], 5),
        (
            vec![
                LaneNegative::CutBarrier { ordinal: 5 },
                LaneNegative::CutBarrier { ordinal: 3 },
            ],
            3,
        ),
    ] {
        let loss = H3DispositionEvidence::from_finalizer_batch(
            &negatives,
            &[Some(9)],
            None,
            None,
            None,
            false,
            &genesis,
            0,
        );
        assert!(matches!(loss, H3DispositionEvidence::StagedLoss { barrier: b } if b == barrier));
    }
    // Exhaustion sticks: later batches cannot revive the allocator.
    let after = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &dead,
        0,
    );
    assert!(matches!(after, H3DispositionEvidence::Exhausted));
    // An unacknowledged loss barrier persists across a clean
    // batch: only the seal's explicit void releases the next mint
    // into Clean, restarting the certified maximum above the voided
    // barrier.
    let unacked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &shed,
        0,
    );
    assert!(matches!(
        unacked,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
    let recovered = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(10)],
        None,
        None,
        None,
        false,
        &shed,
        10,
    );
    assert!(matches!(
        recovered,
        H3DispositionEvidence::Clean {
            staged_max: 10,
            pending_floor: None,
        }
    ));
}

#[test]
fn object_journal_h3_acknowledged_loss_covers_a_quiet_voided_interval() {
    let loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(7), Some(9)],
        None,
        Some(7),
        None,
        false,
        &H3DispositionEvidence::genesis(),
        0,
    );
    assert!(matches!(
        loss,
        H3DispositionEvidence::StagedLoss { barrier: 7 }
    ));

    // The actual seal's exclusive acknowledgement disposes the whole
    // interval below12. No fresh outcome is needed to dispose it again.
    let recovered =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, false, &loss, 12);
    assert!(
        matches!(
            recovered,
            H3DispositionEvidence::Clean {
                staged_max: 11,
                pending_floor: None
            }
        ),
        "an acknowledged quiet interval must not await new calls: {recovered:?}"
    );
}

#[test]
fn object_journal_h3_void_recovery_retains_pending_floors_and_new_loss() {
    let loss = H3DispositionEvidence::StagedLoss { barrier: 7 };
    let pending = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[],
        Some(8),
        None,
        Some(10),
        false,
        &loss,
        12,
    );
    assert!(
        matches!(
            pending,
            H3DispositionEvidence::Clean {
                staged_max: 11,
                pending_floor: Some(8)
            }
        ),
        "a void acknowledgement cannot erase retained work: {pending:?}"
    );

    let unacknowledged =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, false, &loss, 7);
    assert!(matches!(
        unacknowledged,
        H3DispositionEvidence::StagedLoss { barrier: 7 }
    ));

    let new_loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(13)],
        None,
        Some(13),
        None,
        false,
        &loss,
        12,
    );
    assert!(matches!(
        new_loss,
        H3DispositionEvidence::StagedLoss { barrier: 13 }
    ));
    let exhausted =
        H3DispositionEvidence::from_finalizer_batch(&[], &[], None, None, None, true, &loss, 12);
    assert!(matches!(exhausted, H3DispositionEvidence::Exhausted));
}

#[test]
fn object_journal_h3_clean_keeps_unpublished_floor() {
    // The unpublished floor is a fail-safe guard no production
    // path reaches today; pin it at the function level so dropping
    // it fails here instead of surviving silently.
    let genesis = H3DispositionEvidence::genesis();
    let clean = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(5)],
        None,
        None,
        Some(3),
        false,
        &genesis,
        0,
    );
    assert!(
        matches!(
            clean,
            H3DispositionEvidence::Clean {
                staged_max: 5,
                pending_floor: Some(3)
            }
        ),
        "the unpublished floor survives below the staged maximum: {clean:?}"
    );
}

#[test]
fn object_journal_h3_loss_acknowledgement_gates_clean_transition() {
    // N1: loss at position 1, then a clean batch through 2. Without
    // the seal's acknowledgement the barrier persists (never a
    // silent Clean); the acknowledged twin transitions.
    let genesis = H3DispositionEvidence::genesis();
    let loss = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(1)],
        None,
        Some(1),
        None,
        false,
        &genesis,
        0,
    );
    assert!(matches!(
        loss,
        H3DispositionEvidence::StagedLoss { barrier: 1 }
    ));
    let unacked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        None,
        None,
        None,
        false,
        &loss,
        0,
    );
    assert!(
        matches!(unacked, H3DispositionEvidence::StagedLoss { barrier: 1 }),
        "unacknowledged loss persists: {unacked:?}"
    );
    let acked = H3DispositionEvidence::from_finalizer_batch(
        &[],
        &[Some(2)],
        None,
        None,
        None,
        false,
        &loss,
        2,
    );
    assert!(matches!(
        acked,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: None,
        }
    ));
}
