
#[test]
fn object_journal_seal_acknowledges_h3_loss_through_finalizer() {
    // C3 (+carryover 5 + N1): the PRODUCTION joint tick drives the
    // wired path through the ACTUAL H3 finalizer. The finalizer
    // mints a loss; the tick takes it (never caller-supplied),
    // audits, seals, voids and forwards the voided watermark to the
    // finalizer through production code — the test never touches
    // collect/audit/seal/acknowledge. The next mint releases into
    // Clean so genuinely new history seals. A tick with no fresh
    // batch waits on genesis evidence.
    use crate::attach::{BackendSelection, Scope};
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::discovery::hooks::HookRegistry;
    use crate::inventory_semantics::{AttestedSemanticLane, SemanticBatch};
    use crate::semantic_capture::{Invalidation, InvalidationScope, TickOutcome, TickReport};
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    // The lane runs on its own attested subset; the scene keeps
    // its fixture for admission claims across the void.
    let mut lane_fixture = AttestationFixture::new(image_default());
    let mut lane = AttestedSemanticLane::start(
        lane_fixture.take_subset(),
        &Scope::Pid(pid),
        BackendSelection::Auto,
    )
    .expect("shell lane starts");
    let detailed = lane.domain();
    let commit = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                  lane: &mut AttestedSemanticLane,
                  report: TickReport| {
        let batch = SemanticBatch::from_tick_report(detailed, report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
    };
    let invalidation = |position: u64| {
        TickOutcome::Invalidation(Invalidation::scripted(
            detailed,
            InvalidationScope::CoverageFailed,
            Some(position),
        ))
    };
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    // The Session drain holds both quanta; the tick consumes two
    // records per quantum through the real dispatch poll. The tick
    // performs the first bind itself (no manual pre-bind).
    let producers = scene.producers();
    let first = begin_bytes(1, 1, create, 0);
    let next = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
                next.to_vec(),
                end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
            ],
            4,
        ),
        7,
    );
    // Quantum 1: journal history plus a finalizer loss barrier below
    // the collection watermark. The tick takes the loss, voids,
    // reports the voided watermark and forwards it to the finalizer.
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(2)],
            Vec::new(),
            None,
            Some(1),
            false,
        ),
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &bootstrap, &admitted, &mut births)
            .expect_err("taken loss voids")
    };
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(failure.h3_voided, Some(3));
    // A real void already disposed every position below3. With no
    // further calls, an empty finalizer batch must cover that exact
    // acknowledged prefix instead of waiting for a new position.
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(Vec::new(), Vec::new(), None, None, false),
    );
    let quiet = coordinator.take_h3_disposition();
    assert!(
        matches!(
            quiet,
            H3DispositionEvidence::Clean {
                staged_max: 2,
                pending_floor: None
            }
        ),
        "the actual seal acknowledgement must release quiet coverage: {quiet:?}"
    );
    // Quantum 2: a clean finalizer batch releases into Clean past
    // the acknowledged barrier, and genuinely new journal history
    // seals above the void fence. The void cleared admission
    // claims: re-attest for the new history. No manual
    // acknowledgement anywhere: the tick forwarded quantum 1's
    // report through production code.
    let paired_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted_return = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    scene
        .adapter
        .attest_key(&admitted_return)
        .expect("new exact return attests after void");
    commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(vec![invalidation(4)], Vec::new(), None, None, false),
    );
    let fence = scene.adapter.stream.consumed_through;
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let recovered = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &resume, &admitted, &mut births)
            .expect("acknowledged history seals")
    };
    assert_eq!(recovered.prefix.settled().len(), 1);
    // No fresh batch minted: the take yields genesis and the tick
    // waits for coverage instead of certifying across a gap.
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut coordinator,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &resume, &admitted, &mut births)
            .expect_err("stale evidence waits")
    };
    assert_eq!(failure.gap, JournalGap::H3Pending);
}

#[test]
fn object_journal_h3_acknowledgement_checks_retained_session() {
    use crate::discovery::caller_registry::{OsProcessSource, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;

    struct HeldAcknowledgement(Option<H3VoidAcknowledgement>);
    impl H3EvidenceSource for HeldAcknowledgement {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::scripted_loss(1)
        }
    }
    impl H3FinalizerPort for HeldAcknowledgement {
        fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement) {
            assert!(self.0.replace(acknowledgement).is_none());
        }
    }

    for mismatch in 0..4 {
        // Native I/O is substituted by the existing algorithm scene. The
        // actual JointSealTick alone mints each move-only acknowledgement.
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let producers = scene.producers();
        let begin = begin_bytes(1, 1, function_id("C_CreateObject"), 0);
        let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            7,
        );
        let fault = ScriptedFaultCell::steady(7);
        let bootstrap = scene.bootstrap(proof, 0);
        let mut births =
            ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
        let admitted = scene.fixture.admit();
        let mut held = HeldAcknowledgement(None);
        let failure = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut held,
            scene.fixture.attachment(),
            &producers,
        )
        .tick(Some(2), 0, &bootstrap, &admitted, &mut births)
        .expect_err("real seal loss mints a void acknowledgement");
        assert_eq!(failure.gap, JournalGap::H3Loss);
        let voided = failure.h3_voided.unwrap();
        let target = match mismatch {
            0 => producers.clone(),
            1 => crate::attach::SessionDrainProducers::test_pair(
                NativeDomainId::mint(),
                scene.retained_events.clone(),
            ),
            2 => crate::attach::SessionDrainProducers::test_pair(
                producers.native_domain(),
                crate::events::EventsDomain::test_standin(8),
            ),
            _ => crate::attach::SessionDrainProducers::test_pair(
                producers.native_domain(),
                crate::events::EventsDomain::test_standin(producers.events_id()),
            ),
        };
        let mut coordinator = InventoryCoordinator::new(
            crate::attach::Scope::Pid(std::process::id()),
            crate::discovery::hooks::HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        coordinator
            .session_h3_finalizer(&target)
            .unwrap()
            .acknowledge_h3_void(held.0.take().unwrap());
        assert_eq!(
            coordinator.reference_h3_acknowledged_below(),
            if mismatch == 0 { voided } else { 0 },
            "only the exact retained native/EVENTS pair may mutate its H0 namespace"
        );
    }
}

/// The owner's disjoint split wires the staged seal tick: the
/// adapter/model pair from `parts()` is exactly what `wire` takes.
/// Construction alone compiles here; the tick itself stays gated
/// (no `tick`/`tick_collected` call). The read/write model borrows
/// share that same model identity.
#[test]
fn joint_capture_owner_parts_wire_the_seal_tick_without_ticking() {
    use super::joint_driver::JointCaptureOwner;
    use crate::semantics_edge::resources::SemanticResourcePool;

    struct WiredOnlyFinalizer;
    impl H3EvidenceSource for WiredOnlyFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::genesis()
        }
    }
    impl H3FinalizerPort for WiredOnlyFinalizer {
        fn acknowledge_h3_void(&mut self, _acknowledgement: H3VoidAcknowledgement) {
            unreachable!("wired but never ticked");
        }
    }

    let scene = Scene::new(image_default());
    let producers = scene.producers();
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records([], 0),
        7,
    );
    let fault = ScriptedFaultCell::steady(7);
    let mut finalizer = WiredOnlyFinalizer;
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    {
        let (adapter, model) = owner.parts();
        let _tick = JointSealTick::wire(
            adapter,
            model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut finalizer,
            scene.fixture.attachment(),
            &producers,
        );
    }
    assert_eq!(
        owner.ledger().census(),
        0,
        "wiring borrows without charging or ticking"
    );
    let model_via_parts = {
        let (_, model) = owner.parts();
        std::ptr::from_ref(&*model)
    };
    assert_eq!(
        model_via_parts,
        std::ptr::from_ref(owner.model()),
        "parts() and model() borrow the capture's one model"
    );
    let model_mut_via_parts = {
        let (_, model) = owner.parts();
        std::ptr::from_mut(&mut *model)
    };
    assert_eq!(
        model_mut_via_parts,
        std::ptr::from_mut(owner.model_mut()),
        "parts() and model_mut() lend the capture's one model"
    );
}

#[test]
fn object_journal_joint_tick_forwards_void_report() {
    // C3: the production tick forwards the seal's void report to
    // the finalizer exactly once, and only on a voiding seal. A
    // recording fake finalizer takes scripted evidence and records
    // every acknowledgement.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct RecordingFinalizer {
        next: H3DispositionEvidence,
        acked: Vec<H3VoidAcknowledgement>,
    }

    impl H3EvidenceSource for RecordingFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            std::mem::replace(&mut self.next, H3DispositionEvidence::genesis())
        }
    }

    impl H3FinalizerPort for RecordingFinalizer {
        fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement) {
            self.acked.push(acknowledgement);
        }
    }

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    // The tick performs the first bind itself (no manual pre-bind).
    let producers = scene.producers();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let first = begin_bytes(1, 1, create, 0);
    let next = begin_bytes(1, 2, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
                next.to_vec(),
                end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60).to_vec(),
            ],
            4,
        ),
        7,
    );
    // A voiding seal forwards its report exactly once.
    let mut finalizer = RecordingFinalizer {
        next: H3DispositionEvidence::scripted_loss(1),
        acked: Vec::new(),
    };
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    let admitted = scene.fixture.admit();
    let failure = {
        let mut tick = JointSealTick::wire(
            &mut scene.adapter,
            &mut scene.model,
            &mut drain,
            &scene.descriptors,
            &fault,
            &mut finalizer,
            scene.fixture.attachment(),
            &producers,
        );
        tick.tick(Some(2), 0, &bootstrap, &admitted, &mut births)
            .expect_err("taken loss voids")
    };
    assert_eq!(failure.gap, JournalGap::H3Loss);
    assert_eq!(finalizer.acked.len(), 1);
    let acknowledgement = finalizer.acked.pop().unwrap();
    let voided = failure.h3_voided.expect("void report");
    assert_eq!(acknowledgement.for_producers(&producers), Some(voided));
    // A clean seal acknowledges nothing. The clean evidence covers
    // the post-quantum watermark (fence + 2 records).
    let fence = scene.adapter.stream.consumed_through;
    let mut finalizer = RecordingFinalizer {
        next: H3DispositionEvidence::scripted_clean(fence + 2),
        acked: Vec::new(),
    };
    let paired_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    let JournalRecord::End(paired_end) =
        decode_journal_record(&paired_end, &scene.descriptors).unwrap()
    else {
        panic!("paired END")
    };
    let admitted_return = scene
        .fixture
        .admit_original_event("C_CreateObject", paired_end.payload_base().event);
    scene
        .adapter
        .attest_key(&admitted_return)
        .expect("new physical return attests");
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let mut births = ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&resume));
    let admitted = scene.fixture.admit();
    let mut tick = JointSealTick::wire(
        &mut scene.adapter,
        &mut scene.model,
        &mut drain,
        &scene.descriptors,
        &fault,
        &mut finalizer,
        scene.fixture.attachment(),
        &producers,
    );
    tick.tick(Some(2), 0, &resume, &admitted, &mut births)
        .expect("clean history seals");
    assert!(finalizer.acked.is_empty(), "clean seals ack nothing");
}

#[test]
fn object_journal_joint_tick_refuses_foreign_admission() {
    // C2: the joint tick mints from its retained producers plus
    // the quantum's admission, so a foreign admission refuses the
    // quantum with DrainMismatch before anything is collected —
    // one Session's history never collects under another's key.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let producers = scene.producers();
    let mut stranger = Scene::new(image_default());
    stranger.attest();
    let foreign = stranger.fixture.admit();
    let create = function_id("C_CreateObject");
    let fault = ScriptedFaultCell::steady(7);
    let first = begin_bytes(1, 1, create, 0);
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::records(
            vec![
                first.to_vec(),
                end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50).to_vec(),
            ],
            2,
        ),
        7,
    );
    let bootstrap = scene.bootstrap(proof, 0);
    let mut births =
        ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap));
    struct RefusingFinalizer;
    impl H3EvidenceSource for RefusingFinalizer {
        fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
            H3DispositionEvidence::genesis()
        }
    }
    impl H3FinalizerPort for RefusingFinalizer {
        fn acknowledge_h3_void(&mut self, _acknowledgement: H3VoidAcknowledgement) {
            unreachable!("the foreign quantum refuses before any void report");
        }
    }
    let mut finalizer = RefusingFinalizer;
    let mut tick = JointSealTick::wire(
        &mut scene.adapter,
        &mut scene.model,
        &mut drain,
        &scene.descriptors,
        &fault,
        &mut finalizer,
        scene.fixture.attachment(),
        &producers,
    );
    let failure = tick
        .tick(Some(2), 0, &bootstrap, &foreign, &mut births)
        .expect_err("foreign admission refuses the quantum");
    assert_eq!(failure.gap, JournalGap::DrainMismatch);
    assert_eq!(scene.adapter.stream.consumed_through, 0, "nothing collected");
}

#[test]
fn object_journal_seal_enforces_h3_quantum_coverage() {
    // C5: the seal enforces H3 coverage in H0's position space
    // against the collection's allocation watermark — never by
    // comparing H0 tokens to journal ordinals. Short staging or
    // pending below the watermark waits; a loss below it voids
    // once and forgives on re-presentation; exhaustion stops.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    fn scene_with_history() -> (Scene, BootstrapReceipt) {
        let mut scene = Scene::new(image_default());
        let proof = scene.attest();
        let create = function_id("C_CreateObject");
        let begin = begin_bytes(1, 1, create, 0);
        scene.ingest(&begin);
        scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
        let bootstrap = scene.bootstrap(proof, 0);
        (scene, bootstrap)
    }
    fn audit(scene: &Scene, h3: H3DispositionEvidence, h0_below: u64) -> JournalAuditReceipt {
        JournalAuditReceipt::scripted_h0(7, 7, None, 0, h3, scene.closure_generation(), h0_below)
    }
    // Staged short of the watermark waits.
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let short = audit(&scene, H3DispositionEvidence::scripted_clean(4), 6);
    let failure = scene
        .seal_explicit(
            &short,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("short staging waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Pending below the watermark waits even at full staging.
    let pending = audit(
        &scene,
        H3DispositionEvidence::scripted_clean_pending(9, Some(5)),
        6,
    );
    let failure = scene
        .seal_explicit(
            &pending,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("pending below the watermark waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Full coverage seals.
    let covered = audit(
        &scene,
        H3DispositionEvidence::scripted_clean_pending(9, Some(6)),
        6,
    );
    scene
        .seal_explicit(
            &covered,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect("covered quantum seals");
    // A loss below the watermark voids once...
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let loss = audit(&scene, H3DispositionEvidence::scripted_loss(2), 6);
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("loss below the watermark voids");
    assert_eq!(failure.gap, JournalGap::H3Loss);
    // ...is forgiven on re-presentation (the seal waits for clean
    // evidence instead of voiding twice)...
    let failure = scene
        .seal_explicit(
            &loss,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("forgiven loss waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // ...while a loss above the watermark waits without voiding.
    let above = audit(&scene, H3DispositionEvidence::scripted_loss(9), 6);
    let failure = scene
        .seal_explicit(
            &above,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("loss above the watermark waits");
    assert_eq!(failure.gap, JournalGap::H3Pending);
    // Exhaustion stops the adapter permanently.
    let (mut scene, bootstrap) = scene_with_history();
    let frontier = scene.adapter.consumed_frontier();
    let dead = audit(&scene, H3DispositionEvidence::scripted_exhausted(), 6);
    let failure = scene
        .seal_explicit(
            &dead,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("exhaustion stops");
    assert_eq!(failure.gap, JournalGap::H3Exhausted);
    let stopped = scene.seal(&bootstrap).expect_err("stopped adapter refuses");
    assert_eq!(stopped.gap, JournalGap::Stopped);
}

#[test]
fn object_journal_fault_continuity_chains_across_collections() {
    // C6: the checked fault chains cumulatively, not just within one
    // collection. A fault that moves between collections (7,7 then
    // 8,8) no longer voids: the audit absorbs the move (pin 8,
    // chain site), then the seal waits for the new history's
    // attribution (fail closed, no void). A repeat seal still
    // waits on a clean audit: the pin holds with no new absorb.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let first = begin_bytes(1, 1, create, 0);
    scene.ingest(&first);
    scene.ingest(&end_bytes(&first, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal passes");
    assert_eq!(scene.adapter.audit.last_fault, Some(7));
    let second = begin_bytes(1, 2, create, 0);
    scene.ingest(&second);
    scene.ingest(&end_bytes(&second, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60));
    let frontier = scene.adapter.consumed_frontier();
    let moved = JournalAuditReceipt::scripted(
        8,
        8,
        None,
        0,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &moved,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("inter-collection fault move waits for attribution");
    assert_eq!(failure.gap, JournalGap::BoundNotReady);
    assert_eq!(
        scene.adapter.last_seal_wait(),
        crate::semantics_objects::journal::SealWait::AttributionPending
    );
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    assert_eq!(scene.adapter.diagnosis.audit_fault_absorbed_chain, 1);
    assert_eq!(scene.adapter.diagnosis.audit_fault_absorbed_reread, 0);
    assert_eq!(scene.adapter.diagnosis.void_audit, 0);
    // A repeat seal still waits for the same attribution on a
    // clean audit: the pin holds, nothing voids, and no new
    // absorb counts.
    let repeat = scene
        .seal_explicit(
            &moved,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("repeat seal still waits for attribution");
    assert_eq!(repeat.gap, JournalGap::BoundNotReady);
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    assert_eq!(scene.adapter.diagnosis.audit_fault_absorbed_chain, 1);
    assert_eq!(scene.adapter.diagnosis.audit_fault_absorbed_reread, 0);
    assert_eq!(scene.adapter.diagnosis.void_audit, 0);
}

#[test]
fn object_journal_seal_rereads_fault_at_seal_time() {
    // C6: the seal re-reads the native fault cell at seal time. A
    // clean collection pair that moved before the seal absorbs;
    // the fresh reading becomes the new baseline.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let moved = ScriptedFaultCell::steady(8);
    scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &moved,
        )
        .expect("seal-time fault move absorbs");
    assert_eq!(scene.adapter.diagnosis.audit_fault_absorbed_reread, 1);
    assert_eq!(scene.adapter.audit.last_fault, Some(8));
    // The fresh baseline holds: the old epoch no longer chains.
    let stale = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut ScriptedBirthSource::once(SessionBirthEvidence::scripted_for_receipt(&bootstrap)),
            &ScriptedFaultCell::steady(7),
        )
        .expect_err("stale epoch refuses");
    assert_eq!(stale.gap, JournalGap::FaultChanged);
}

#[test]
fn object_journal_reader_discards_void_the_seal() {
    // C6: the retained reader surfaces consumed discards, and a
    // collection spanning one voids the seal (lost history is never
    // silently skipped). A clean re-collection seals new history
    // above the fence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    scene.bind_session_drain();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    let mut script = BusyScript::new(vec![begin.to_vec(), end.to_vec()]);
    script.discard_bump = Some((1, 1));
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let fault = ScriptedFaultCell::steady(7);
    let collection =
        scene
            .adapter
            .collect_from_drain(&mut drain, &scene.descriptors, None, &fault, 0);
    assert_eq!(collection.discarded_delta, 1);
    let bootstrap = scene.bootstrap(proof, 0);
    let failure = scene
        .seal_collected(&bootstrap, &collection)
        .expect_err("spanned discards void");
    assert_eq!(failure.gap, JournalGap::Discarded);
    // A clean re-collection seals genuinely new history above the
    // fence. The void cleared admission claims: re-attest.
    let fence = scene.adapter.stream.consumed_through;
    scene.attest();
    let next = begin_bytes(1, 2, create, 0);
    let next_end = end_bytes(&next, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 60);
    scene.prepare_record_claims(&[next.to_vec(), next_end.to_vec()]);
    let script = BusyScript::new(vec![next.to_vec(), next_end.to_vec()]);
    let mut drain = crate::events::EventDrain::over_test_domain(script, 7);
    let collection = scene.adapter.collect_from_drain(
        &mut drain,
        &scene.descriptors,
        None,
        &fault,
        scene.fixture.h0_allocated_below(),
    );
    assert_eq!(collection.discarded_delta, 0);
    let grant = SessionBirthGrant::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence,
        scene.closure_generation(),
    );
    let resume = BootstrapReceipt::attest(&scene.adapter, &grant).expect("fence absence attests");
    let recovered = scene
        .seal_collected(&resume, &collection)
        .expect("clean history seals");
    assert_eq!(recovered.prefix.settled().len(), 1);
}

#[test]
fn object_journal_failed_birth_take_refuses_without_void() {
    // C1: the seal pulls one fresh birth observation per seal; a
    // failed take refuses without voiding (the next tick takes
    // again), exactly like unverified native evidence.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    struct FailingBirthSource;

    impl BirthEvidenceSource for FailingBirthSource {
        fn take_birth_evidence(
            &mut self,
 _cut: crate::semantics_objects::journal::SealCut,
        ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
            Err(crate::attach::BirthObservationRefusal::CustodyLost)
        }
    }

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    let mut failing = FailingBirthSource;
    let failure = scene
        .adapter
        .seal(
            &mut scene.model,
            &audit,
            &bootstrap,
            frontier,
            &mut failing,
            &cell,
        )
        .expect_err("failed take refuses");
    assert_eq!(failure.gap, JournalGap::BootstrapMismatch);
    assert_eq!(failure.h3_voided, None);
    // Nothing voided: a fresh take seals the same staged history.
    let success = scene.seal(&bootstrap).expect("fresh take seals");
    assert_eq!(success.prefix.settled().len(), 1);
}
