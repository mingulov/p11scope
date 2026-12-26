
/// HistoryLoss: a seal failure disposing a staged Init+terminal
/// pair preserves the observed completion as an unknown-key row
/// (the S1 stands without object proof) beside counted
/// `record_lost`; live S1 is untouched and the feed still degrades
/// for its next clean point.
#[test]
fn key_operation_history_loss_preserves_observed_pair_as_unknown() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Definite history first (it also retains the projection): one
    // completed Sign through Joint seals.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &init),
        SealApplyOutcome::ReplayedOne
    );
    assert_eq!(
        guarded.drive_joint(&joint_key, joint_id, &sign),
        SealApplyOutcome::ReplayedOne
    );
    // A second pair stages but its seal fails with real loss (a
    // fault moved under it): both dispose.
    let (facts_init, pos_init) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, pos_init, facts_init);
    let (facts_sign, pos_sign) = guarded.admit_shape(&sign);
    guarded.observe(&joint_key, pos_sign, facts_sign);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::FaultChanged,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            joint_id,
            &failure,
            &mut h3,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::Degraded { disposed: 2 }
    );
    assert_eq!(
        guarded.edge_calls(joint_id),
        2,
        "loss disposal never reduces through live S1"
    );
    assert!(pos_init < pos_sign, "non-vacuous: the pair staged in order");
    // The observed completion rows unknown-key beside the counted
    // proof loss; the proved history stands.
    let observations = guarded.registry.joint_observations(18);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "authority_lost")
    );
    let preserved = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("the observed Init+terminal pair rows unknown-key");
    assert_eq!((preserved.completed, preserved.active), (1, 0));
    assert!(
        observations
            .key_operations
            .iter()
            .any(|row| row.category == "sign" && row.completed == 1),
        "the proved history stands beside the preserved row"
    );
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "record_lost",
            count: 2,
        }]
    );
}

/// Mid-fallback resource refusal preserves the still-queued
/// remainder: the first head replays, the second refuses (live S1
/// invalidates with terminals teed, no leaked opens — N14), and the
/// remaining fully-observed Init+terminal pair rows unknown-key
/// beside the counted `record_lost`, instead of disposing
/// counts-only like the failed head.
#[test]
fn key_operation_mid_fallback_refusal_preserves_remaining_pair_as_unknown() {
    use crate::semantics_edge::resources::REDUCER_BASE_CHARGE;

    // One seal replay's machine growth (N14 probe): the fallback
    // replay reserves the same.
    let growth = {
        let mut probe = GuardedScene::new();
        let bootstrap = probe.scene.bootstrap();
        let key = probe.key(1);
        assert!(probe.registry.install_joint_receipt(key.clone(), bootstrap));
        let (_, id) = probe.register(1);
        let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (facts, position) = probe.admit_shape(&shape);
        probe.observe(&key, position, facts);
        probe
            .registry
            .publish_with_ledger(probe.scene.adapter.ledger_mut());
        ingest_call(&mut probe.scene, &shape, position);
        let seal = probe.scene.seal().expect("probe quantum seals");
        let before = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert_eq!(
            probe.registry.deliver_joint_algorithm_seal_for_test(
                id,
                &seal,
                &probe.scene.model,
                probe.scene.adapter.ledger_mut()
            ),
            SealApplyOutcome::ReplayedOne
        );
        let after = probe.registry.semantic_resource_snapshot().charged_bytes;
        assert!(after > before, "probe: replay reserves");
        after - before
    };

    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // Four staged heads: two lone Inits on distinct sessions, then a
    // complete Init+terminal pair on a third session.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let mut init8 = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init8.session = Some(8);
    let mut init9 = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    init9.session = Some(9);
    let mut sign9 = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    sign9.session = Some(9);
    let stage = |guarded: &mut GuardedScene, shape: &ShapedS1| {
        let (facts, position) = guarded.admit_shape(shape);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    };
    let before_staging = guarded.registry.semantic_resource_snapshot().charged_bytes;
    stage(&mut guarded, &init);
    stage(&mut guarded, &init8);
    let staged_two = guarded.registry.semantic_resource_snapshot().charged_bytes - before_staging;
    stage(&mut guarded, &init9);
    stage(&mut guarded, &sign9);
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        4,
        "the refused head plus the remaining pair are queued"
    );

    // Room for exactly one replay plus 512 bytes of the second
    // machine-only growth (1024): replay two must refuse. The clamp
    // baseline already holds the staged charges, so the N14 formula
    // sheds the two-head staged cost it implicitly carried.
    guarded
        .registry
        .clamp_semantic_resource_room_for_test(REDUCER_BASE_CHARGE + growth + 512 - staged_two);
    let failure = guarded.scene.adapter.scripted_failure(
        JournalGap::ClosureStale,
        &bootstrap,
        crate::semantics_objects::ObjectEffects::default(),
    );
    let mut clean = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut clean,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert_eq!(outcome, FailureApplyOutcome::FellBack { replayed: 1 });
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "refusal disposes the rest as history"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "fallback still degrades the feed"
    );
    assert_eq!(
        guarded.edge_calls(joint_id),
        1,
        "only the first head replays: the refused head and the remainder \
         never reduce through live S1"
    );

    // Live S1 ended Unknown with terminals teed: no leaked opens. The
    // disposed failed head latches the loss reason; counts stay
    // honest with or without preservation.
    let observations = guarded.registry.joint_observations(19);
    assert_eq!(
        (observations.status, observations.reason),
        (ObsStatus::Partial, "authority_lost")
    );
    let row = observations
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("the replayed start's terminal routes to unknown-key");
    assert_eq!((row.unknown, row.active), (1, 0));
    assert_eq!(
        row.completed, 1,
        "the remaining observed pair rows its completion beside the counted loss"
    );
    assert_eq!(
        observations.unattributed,
        vec![
            crate::key_operation_projection::UnattributedRow {
                reason: "record_lost",
                count: 3,
            },
            crate::key_operation_projection::UnattributedRow {
                reason: "proof_refused_fallback",
                count: 1,
            },
        ]
    );
    // At least the replay refusal fired (the `replayed: 1` pin above
    // proves it); the preservation assoc mint may additionally refuse
    // under this clamp, degrading to refused-terminal accounting —
    // the completion still rows either way, so the exact count is
    // mint byte-accounting, not this seam's contract.
    assert!(
        guarded.registry.semantic_resource_snapshot().refused >= 1,
        "the head-two replay refused"
    );
    assert_eq!(guarded.scene.adapter.ledger().charged_bytes(), 0);
    let pool = guarded.registry.semantic_resource_snapshot();
    let reserve = guarded.registry.semantic_storage_reserver();
    assert_semantic_pool_refunded_after_drop(guarded, reserve, pool.limit_bytes);
}

/// The capture owner holds ONE ledger: a staged H9 charge plus its
/// association mint account together in one census/total, so either
/// release frees allowance for the other role. Scalar-role charges
/// stay distinct operations; only the same-wire bridge joins roles.
#[test]
fn joint_capture_owner_single_ledger_accounts_staged_and_assoc() {
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::JointCaptureOwner;

    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    assert_eq!(owner.ledger().census(), 0);
    assert_eq!(owner.ledger().charged_bytes(), 0);
    owner.ledger_mut().charge(7, 40).expect("staged charges");
    assert_eq!(owner.ledger().staged(), 1);
    assert_eq!(owner.ledger().charged_bytes(), 40);
    let ticket = owner.ledger_mut().mint_keyassoc(24).expect("assoc mints");
    assert_eq!(owner.ledger().census(), 2);
    assert_eq!(owner.ledger().charged_bytes(), 64);
    owner.ledger_mut().release_keyassoc(ticket);
    assert_eq!(owner.ledger().charged_bytes(), 40);
    owner.ledger_mut().release(7, 40);
    assert_eq!(owner.ledger().staged(), 0);
    assert_eq!(owner.ledger().charged_bytes(), 0);
    assert_eq!(owner.ledger().census(), 0);
}

/// A coordinator commit borrows the capture owner's ledger: a Joint
/// call observed then committed stages its H9 charge into the owner's
/// ledger through the real commit path, not the fallback.
#[test]
fn joint_capture_owner_commit_batch_stages_into_owned_ledger() {
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;

    let mut coordinator = InventoryCoordinator::new(
        crate::attach::Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("generous limits"),
    )
    .expect("coordinator builds");
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let module = ModuleKey::Physical {
        dev_major: 1,
        dev_minor: 2,
        ino: 3,
        sha256: None,
    };
    let caller = CallerId(7);
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let key = InstanceKey::scripted(
        domain,
        ImageIdentity {
            task_cookie: 101,
            exec_id: 1,
        },
        InstanceId::from_raw(1),
        module.clone(),
    );
    {
        let registry = coordinator.registry_mut();
        registry.scripted_module_edge(module, caller);
        assert!(
            registry.install_joint_receipt(key.clone(), bootstrap),
            "the receipt install fits the instance bound"
        );
        registry.note_instance(AdmittedInstance::scripted(key.clone(), caller));
    }
    coordinator
        .commit_batch(false)
        .expect("registration commits");
    let id = RegistryInstanceId::from_raw(0);
    assert_eq!(
        coordinator.registry().feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "the installed receipt selects Joint through the commit"
    );
    assert_eq!(coordinator.joint_capture().ledger().staged(), 0);
    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let admitted = admit_call_input(&mut scene, &shape);
    scene.adapter.attest_key(&admitted).expect("call attests");
    let (facts, position) = (admitted.s1_facts().clone(), admitted.h0_ordinal());
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            position,
            facts,
        ));
    coordinator
        .commit_batch(false)
        .expect("observation commits");
    assert_eq!(
        coordinator.joint_capture().ledger().staged(),
        1,
        "the commit stages the Joint call into the owner's ledger"
    );
    assert!(
        coordinator.joint_capture().ledger().charged_bytes() > 0,
        "the staged call charges the owner's bytes"
    );
}

/// The owner holds ONE ledger behind its adapter: a genuine origin
/// minted by raw collection through the owner's adapter survives the
/// bridge into a publication-side charge, and the adapter observes the
/// publication's census. The failure twin charges the same genuine
/// origin against a second owner's ledger — seeded with a live
/// same-ID reservation so only the generation check can refuse — and
/// must refuse, proving the generation check is real and the pass is
/// not vacuous.
#[test]
fn joint_capture_owner_adapter_origins_survive_the_owner_bridge() {
    use crate::attach::SessionDrainProducers;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::LedgerRefusal;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawJointQuantum};

    let rows = publish_object_descriptors();
    assert!(verify_object_descriptors(&rows));
    let begin = begin_bytes(1, 1, function_id("C_Sign"), 0);
    let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100);
    let events = EventsDomain::test_standin(0xf201);
    let producers = SessionDrainProducers::test_pair(NativeDomainId::mint(), events.clone());
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let fault = SteadyFaultCell(7);
    let quantum = RawJointQuantum::collect_with_adapter(
        &mut drain,
        &rows,
        2,
        &fault,
        &producers,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .expect("a genuine BEGIN+END quantum collects through the owner's adapter");
    let (h0, _) = quantum
        .h0_input(producers.native_domain(), 2)
        .expect("the completed quantum lends its H0 input");
    let origin = h0
        .iter()
        .find_map(|record| record.joint_resource.as_ref())
        .expect("the completed END projects a genuine adapter origin");
    assert!(
        origin.matches_native(producers.native_domain()),
        "the origin names its actual native domain"
    );
    owner
        .ledger_mut()
        .charge_collected(producers.native_domain(), 1, 300, Some(origin))
        .expect("the owner's ledger honors its own adapter's origins");
    assert_eq!(
        owner.adapter().ledger().staged(),
        1,
        "one ledger: the adapter observes the publication-side charge"
    );
    assert_eq!(
        owner.ledger().census(),
        1,
        "one census across the bridge: the staged payload joins the raw operation"
    );
    assert_eq!(
        owner.adapter().ledger().census(),
        1,
        "the adapter observes the same absolute census"
    );
    let mut foreign = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    // Seed the foreign ledger with a live first reservation: both tables
    // mint sequentially from one, so the foreign operation carries the
    // same numeric reservation ID as the local raw operation, under a
    // different role (H8Open leaves the H9Staged role free and its key
    // unused). Without generation validation the bridged charge would
    // join that operation; only the generation check refuses it.
    foreign
        .ledger_mut()
        .charge_h8open(9, 10)
        .expect("the foreign ledger holds a live reservation");
    assert!(
        matches!(
            foreign
                .ledger_mut()
                .charge_collected(producers.native_domain(), 1, 300, Some(origin)),
            Err(LedgerRefusal::ReplayRefused)
        ),
        "a foreign ledger still refuses the genuine origin"
    );
    assert_eq!(
        foreign.ledger().census(),
        1,
        "the refused charge leaves the foreign census unchanged"
    );
    assert_eq!(
        foreign.ledger().staged(),
        0,
        "the refused charge stages nothing foreign"
    );
    assert_eq!(
        foreign.ledger().charged_bytes(),
        10,
        "the refused charge adds no foreign bytes"
    );
}

/// Real-pipeline 4096/4097 through the owner's ledger: 4096 Joint calls
/// observed and committed stage into the capture owner's ledger (census
/// 4096, bytes exact, pool delta exact); the 4097th refuses Full and the
/// feed falls back in order (C4) — replayed S1-direct, staged charges
/// released exactly, no residue from the refused call. An S1Only-direct
/// twin (same facts, same order, teed under the same capture-wide latch)
/// proves S1 facts intact: identical reducers, identical pool deltas,
/// identical key-use rows, and joint observations still unavailable
/// (no invented object facts) before and after the fallback.
#[test]
fn joint_capture_owner_pipeline_stages_4096_then_full_falls_back_exact() {
    use crate::discovery::caller_registry::OsProcessSource;
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, REDUCER_BASE_CHARGE};

    struct Pipeline {
        coordinator: InventoryCoordinator<OsProcessSource>,
        scene: JointScene,
        caller: CallerId,
        domain: NativeDomainId,
        module: ModuleKey,
    }

    impl Pipeline {
        fn coordinator() -> InventoryCoordinator<OsProcessSource> {
            InventoryCoordinator::new(
                crate::attach::Scope::Pid(std::process::id()),
                crate::discovery::hooks::HookRegistry::builtin(),
                Vec::new(),
                vec![],
                OsProcessSource,
                RegistryLimits::new(16, 16, 16, 4096, 4096, 16).expect("generous limits"),
            )
            .expect("coordinator builds")
        }

        fn new() -> Self {
            let mut coordinator = Self::coordinator();
            let scene = JointScene::new();
            let module = ModuleKey::Physical {
                dev_major: 1,
                dev_minor: 2,
                ino: 3,
                sha256: None,
            };
            let caller = CallerId(7);
            let domain = NativeDomainId::try_mint().expect("fresh domain");
            coordinator
                .registry_mut()
                .scripted_module_edge(module.clone(), caller);
            coordinator
                .registry_mut()
                .pose_caller_predates_capture(caller);
            Self {
                coordinator,
                scene,
                caller,
                domain,
                module,
            }
        }

        /// Register `key` (Joint iff `joint`) and return its instance id.
        /// One registration commit per instance keeps ids ordered.
        fn register(
            &mut self,
            joint: bool,
            cookie: u64,
            router: u64,
            id: RegistryInstanceId,
        ) -> InstanceKey {
            let key = InstanceKey::scripted(
                self.domain,
                ImageIdentity {
                    task_cookie: cookie,
                    exec_id: 1,
                },
                InstanceId::from_raw(router),
                self.module.clone(),
            );
            {
                let registry = self.coordinator.registry_mut();
                if joint {
                    let bootstrap = self.scene.bootstrap();
                    assert!(
                        registry.install_joint_receipt(key.clone(), bootstrap),
                        "the receipt install fits the instance bound"
                    );
                }
                registry.note_instance(AdmittedInstance::scripted(key.clone(), self.caller));
            }
            self.coordinator
                .commit_batch(false)
                .expect("registration commits");
            assert_eq!(
                self.coordinator.registry().feed_mode_for_test(id),
                Some(if joint {
                    FeedMode::Joint
                } else {
                    FeedMode::S1Only
                }),
                "registration selects the intended feed"
            );
            key
        }

        fn admit(&mut self, session: Option<u64>) -> (SemanticCall, u64) {
            let mut shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
            shape.session = session;
            let admitted = admit_call_input(&mut self.scene, &shape);
            self.scene
                .adapter
                .attest_key(&admitted)
                .expect("call attests");
            (admitted.s1_facts().clone(), admitted.h0_ordinal())
        }

        fn observe(&mut self, key: &InstanceKey, facts: SemanticCall, position: u64) {
            self.coordinator.registry_mut().observe_instance_semantic(
                AdmittedInstanceCall::scripted(key.clone(), self.caller, position, facts),
            );
        }

        fn commit(&mut self) {
            self.coordinator
                .commit_batch(false)
                .expect("observation commits");
        }

        fn reducer(&self, id: RegistryInstanceId) -> &EdgeSemantics {
            self.coordinator
                .registry()
                .instance_semantic_edges()
                .find(|record| record.id == id)
                .expect("edge retained")
                .semantics
                .as_ref()
                .expect("reducer materialized")
        }
    }

    // Main: one Joint feed. Twin: a silent Joint latch (id 0, never
    // called — it only activates capture-wide accounting) plus the
    // S1Only-direct twin feed (id 1) under the same teed path.
    let mut main = Pipeline::new();
    let main_id = RegistryInstanceId::from_raw(0);
    let main_key = main.register(true, 101, 1, main_id);
    let mut twin = Pipeline::new();
    let latch_id = RegistryInstanceId::from_raw(0);
    twin.register(true, 201, 11, latch_id);
    let twin_id = RegistryInstanceId::from_raw(1);
    let twin_key = twin.register(false, 102, 2, twin_id);
    assert_eq!(twin.coordinator.joint_capture().ledger().census(), 0);

    let main_base = main
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    let twin_base = twin
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;

    // Round 0 pins the per-call staged bytes; the remaining 4095
    // observations batch into one commit (loop shape is free; the
    // refusal-twin exactness below is not). Each round runs its own
    // session, so every replayed init opens genuinely (same-session
    // inits would dedupe to one live open, hiding the assoc load).
    let (facts, position) = main.admit(Some(SESSION));
    let (twin_facts, twin_position) = twin.admit(Some(SESSION));
    assert_eq!(position, twin_position, "lockstep admissions agree");
    assert_eq!(
        (
            facts.function.as_str(),
            facts.rv,
            facts.session,
            facts.mechanism,
            facts.capture,
            facts.ts_ns
        ),
        (
            twin_facts.function.as_str(),
            twin_facts.rv,
            twin_facts.session,
            twin_facts.mechanism,
            twin_facts.capture,
            twin_facts.ts_ns
        ),
        "lockstep facts agree"
    );
    main.observe(&main_key, facts, position);
    twin.observe(&twin_key, twin_facts, twin_position);
    main.commit();
    twin.commit();
    assert_eq!(main.coordinator.joint_capture().ledger().staged(), 1);
    assert_eq!(main.coordinator.joint_capture().ledger().census(), 1);
    let bytes_one = main.coordinator.joint_capture().ledger().charged_bytes();
    assert!(bytes_one > 0, "the staged call charges owner bytes");
    assert_eq!(twin.coordinator.joint_capture().ledger().staged(), 0);
    assert_eq!(
        main.reducer(main_id).calls(),
        0,
        "staged calls await seal replay"
    );
    assert_eq!(twin.reducer(twin_id).calls(), 1);
    // Round 0 also prepays the owner's fixed table once; measured,
    // never hardcoded (see the ledger twin).
    let main_round0_pool = main
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    let main_table_prepay = main_round0_pool
        - main_base
        - REDUCER_BASE_CHARGE
        - (bytes_one as usize + OWNED_ALLOCATION_PADDING);
    assert!(main_table_prepay > 0, "round 0 prepays the owner table");

    for round in 1..4096 {
        let (facts, position) = main.admit(Some(SESSION + round));
        let (twin_facts, twin_position) = twin.admit(Some(SESSION + round));
        assert_eq!(position, twin_position, "lockstep admissions agree");
        main.observe(&main_key, facts, position);
        twin.observe(&twin_key, twin_facts, twin_position);
    }
    main.commit();
    twin.commit();
    assert_eq!(
        main.coordinator.joint_capture().ledger().census(),
        4096,
        "4096 staged calls share one owner census"
    );
    assert_eq!(main.coordinator.joint_capture().ledger().staged(), 4096);
    let bytes_4096 = main.coordinator.joint_capture().ledger().charged_bytes();
    assert_eq!(
        bytes_4096,
        4096 * bytes_one,
        "uniform shapes charge uniform bytes"
    );
    assert_eq!(
        main.coordinator.registry().feed_mode_for_test(main_id),
        Some(FeedMode::Joint),
        "the full feed stays Joint: Full only fires on the next stage"
    );
    // Pool delta: round 0 paid the reducer base plus the one table
    // prepay; the remaining 4095 staged roles add exactly one pool
    // lease (bytes + 32) each — the exact S1/shared-pool interplay.
    let main_staged_pool = main
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    assert_eq!(
        main_staged_pool - main_round0_pool,
        4095 * (bytes_one as usize + OWNED_ALLOCATION_PADDING),
        "each further staged role adds exactly its pool lease"
    );
    assert_eq!(main.reducer(main_id).calls(), 0);
    assert_eq!(twin.reducer(twin_id).calls(), 4096);
    assert_eq!(twin.coordinator.joint_capture().ledger().staged(), 0);

    // The 4097th reuses round 0's session (a duplicate init: no new
    // open, nothing held): Full refuses the stage, and the feed falls
    // back in order — the old publication below must survive that.
    let (facts, position) = main.admit(Some(SESSION));
    let (twin_facts, twin_position) = twin.admit(Some(SESSION));
    assert_eq!(position, twin_position, "lockstep admissions agree");
    main.observe(&main_key, facts, position);
    twin.observe(&twin_key, twin_facts, twin_position);
    let main_pool_before = main.coordinator.registry().semantic_resource_snapshot();
    let observations_before = main.coordinator.registry().joint_observations(7);
    assert_eq!(
        observations_before,
        crate::key_operation_projection::ObjectObservations::unavailable(
            7,
            "bootstrap_unavailable"
        ),
        "no seal delivered: the publication is unavailable, never invented"
    );
    twin.commit();
    let ((), fallback_peak, fallback_allocs, fallback_requested) =
        crate::test_alloc::counted_peak_during(|| {
            main.coordinator
                .commit_batch(false)
                .expect("the 4097th commits through ordered fallback");
        });
    assert!(
        !fallback_peak.incomplete,
        "the fallback commit stays within the peak tracker"
    );
    // Full fired exactly once and drained the staged queue in order.
    assert_eq!(
        main.coordinator.registry().joint_direct_fallback(),
        1,
        "the 4097th stage refused Full exactly once"
    );
    assert_eq!(
        main.coordinator.registry().feed_mode_for_test(main_id),
        Some(FeedMode::S1Only),
        "ordered fallback degrades the feed to S1Only"
    );
    assert_eq!(
        main.reducer(main_id).calls(),
        4097,
        "every staged call replays S1-direct in order, then the 4097th reduces"
    );
    // The refused stage allocates nothing: every staged charge
    // released exactly once, no orphan bytes, no partial lease.
    assert_eq!(main.coordinator.joint_capture().ledger().staged(), 0);
    assert_eq!(
        main.coordinator.joint_capture().ledger().census(),
        twin.coordinator.joint_capture().ledger().census(),
        "fallback joins leave the same live operations as direct mints"
    );
    assert_eq!(
        main.coordinator.joint_capture().ledger().charged_bytes(),
        twin.coordinator.joint_capture().ledger().charged_bytes(),
        "fallback joins charge the same live bytes as direct mints"
    );
    assert_eq!(
        main.coordinator.joint_capture().ledger().census(),
        4096,
        "4096 live associations hold the census; the refused 4097th holds nothing"
    );
    // Twin equality: S1 facts, pool, and key-use rows match the
    // never-staged direct reduction exactly.
    assert_s1_equal(main.reducer(main_id), twin.reducer(twin_id));
    let main_pool_after = main
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    let twin_pool_after = twin
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    assert_eq!(
        main_pool_after - main_base,
        twin_pool_after - twin_base,
        "staged charges refund exactly: the fallback pool equals the direct pool"
    );
    assert_eq!(
        main_pool_after,
        main_pool_before.charged_bytes + (twin_pool_after - twin_base)
            - (main_staged_pool - main_base),
        "pool snapshot delta exact across the fallback commit"
    );
    let main_keyuse = main.coordinator.registry().keyuse_for_test();
    let twin_keyuse = twin.coordinator.registry().keyuse_for_test();
    assert_eq!(main_keyuse.open().len(), twin_keyuse.open().len());
    assert_eq!(main_keyuse.open().len(), 4096, "every replayed open mints");
    assert_eq!(
        main_keyuse.refused_opens().len(),
        twin_keyuse.refused_opens().len()
    );
    assert_eq!(
        main_keyuse.refused_opens().len(),
        0,
        "the duplicate 4097th init opens nothing and refuses nothing"
    );
    // The fallback invents no object facts, but its replayed calls
    // are counted, not dropped: the section turns partial under the
    // fallback reason with every replayed call in one count.
    assert_fallback_counts_only(
        main.coordinator.registry().joint_observations(7),
        &observations_before,
        4097,
    );
    assert_no_birth_counts_only(
        twin.coordinator.registry().joint_observations(7),
        &observations_before,
        4097,
    );
    println!(
        "H3_MEM_4096_4097 {{\"staged_bytes_4096\": {bytes_4096}, \
         \"fallback_live_bytes\": {}, \"fallback_peak_bytes\": {}, \
         \"fallback_cumulative_requested_bytes\": {fallback_requested}, \
         \"fallback_allocation_requests\": {fallback_allocs}, \
         \"main_pool_delta\": {}, \"twin_pool_delta\": {}}}",
        fallback_peak.live_bytes,
        fallback_peak.peak_bytes,
        main_pool_after - main_base,
        twin_pool_after - twin_base,
    );
}
