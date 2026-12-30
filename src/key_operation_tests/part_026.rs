
/// Ledger-level 4096/4097: 4096 staged charges fill the owner's census;
/// the 4097th refuses Full allocating nothing — census, bytes and the
/// shared pool stay exactly put (preflight fails before the pool lease
/// and the table insert, per H9 charge-before-allocation).
#[test]
fn joint_capture_owner_ledger_4097th_charge_refuses_without_allocating() {
    use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, SemanticResourcePool};
    use crate::semantics_objects::journal::LedgerRefusal;
    use crate::semantics_objects::journal::joint_driver::JointCaptureOwner;

    let pool = SemanticResourcePool::default();
    let base = pool.snapshot().charged_bytes;
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    owner.ledger_mut().charge(0, 40).expect("staged charges");
    // The first charge prepays the fixed 4096-slot table once (H9
    // charge-before-allocation); every later charge adds exactly its
    // own pool lease. Measured, never hardcoded: the table size is a
    // layout fact, the once-only prepay is the invariant.
    let pool_after_first = pool.snapshot().charged_bytes;
    let table_prepay = pool_after_first - base - (40 + OWNED_ALLOCATION_PADDING);
    assert!(table_prepay > 0, "the first charge prepays the table");
    for ticket in 1..4096 {
        owner
            .ledger_mut()
            .charge(ticket, 40)
            .expect("staged charges");
    }
    assert_eq!(owner.ledger().census(), 4096);
    assert_eq!(owner.ledger().staged(), 4096);
    assert_eq!(owner.ledger().charged_bytes(), 4096 * 40);
    let pool_full = pool.snapshot().charged_bytes;
    assert_eq!(
        pool_full - pool_after_first,
        4095 * (40 + OWNED_ALLOCATION_PADDING),
        "one pool lease per further live role, no second table prepay"
    );
    let (result, peak, allocs, requested) =
        crate::test_alloc::counted_peak_during(|| owner.ledger_mut().charge(4096, 40));
    assert!(
        matches!(result, Err(LedgerRefusal::Full)),
        "the 4097th charge refuses Full"
    );
    assert!(!peak.incomplete);
    assert_eq!(
        (peak.live_bytes, peak.peak_bytes),
        (0, 0),
        "the refused charge retains nothing"
    );
    assert_eq!(
        (allocs, requested),
        (0, 0),
        "the refused charge requests nothing"
    );
    assert_eq!(owner.ledger().census(), 4096);
    assert_eq!(owner.ledger().staged(), 4096);
    assert_eq!(owner.ledger().charged_bytes(), 4096 * 40);
    assert_eq!(
        pool.snapshot().charged_bytes,
        pool_full,
        "the refused charge moves no pool bytes"
    );
}

/// Below-prepay Joint staging refusal through the owner commit path:
/// a generous twin stages one Joint observation (measuring the
/// staged bytes and the once-only table prepay), an S1Only twin
/// under capture-wide accounting measures the direct-commit pool
/// delta and its owner-ledger assoc bytes, and the refusal twin —
/// pool pinned pre-registration to exactly the direct commit's
/// non-prepay need, provably below the table prepay — commits the
/// same observation gracefully through `commit_batch`: Full fires
/// exactly once at the stage, ordered fallback reduces S1-direct,
/// and the assoc mint refuses into a refused key-use row. The
/// owner ledger bears no trace (census, staged and charged bytes
/// all zero), the pool moves exactly the non-prepay delta (both
/// refused ledger contacts moved zero pool bytes), and S1 reduces
/// identically to the direct twin.
#[test]
fn joint_capture_owner_commit_batch_below_prepay_refuses_full_gracefully() {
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
        fn new() -> Self {
            let mut coordinator = InventoryCoordinator::new(
                crate::attach::Scope::Pid(std::process::id()),
                crate::discovery::hooks::HookRegistry::builtin(),
                Vec::new(),
                vec![],
                OsProcessSource,
                RegistryLimits::new(16, 16, 16, 1024, 1024, 16).expect("generous limits"),
            )
            .expect("coordinator builds");
            let scene = JointScene::new();
            let module = ModuleKey::Known {
                identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 2, 3),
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

        fn pool_charged(&self) -> usize {
            self.coordinator
                .registry()
                .semantic_resource_snapshot()
                .charged_bytes
        }
    }

    fn shape_of(facts: &SemanticCall) -> (String, u64, u64, u64, u32, u64) {
        (
            facts.function.clone(),
            facts.rv,
            facts.session,
            facts.mechanism,
            facts.capture,
            facts.ts_ns,
        )
    }

    // Healthy twin: generous pool; the observation stages.
    let mut healthy = Box::new(Pipeline::new());
    let healthy_id = RegistryInstanceId::from_raw(0);
    let healthy_base = healthy.pool_charged();
    let healthy_key = healthy.register(true, 101, 1, healthy_id);
    let healthy_reg = healthy.pool_charged();
    let registration_delta = healthy_reg - healthy_base;
    assert!(
        registration_delta > 0,
        "the consumed receipt retains its paid grant-table allocation"
    );
    assert!(
        healthy
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.semantics.is_none()),
        "the reducer base still lands only at first reduction"
    );
    let (h_facts, h_pos) = healthy.admit(Some(SESSION));
    // S1Only twin under capture-wide accounting: a silent Joint
    // latch plus the direct feed.
    let mut s1 = Box::new(Pipeline::new());
    s1.register(true, 201, 11, RegistryInstanceId::from_raw(0));
    let s1_id = RegistryInstanceId::from_raw(1);
    let s1_key = s1.register(false, 102, 2, s1_id);
    let (s1_facts, s1_pos) = s1.admit(Some(SESSION));
    // Refusal twin: admitted early for lockstep; pinned and
    // registered after the twins measure its headroom.
    let mut refusal = Box::new(Pipeline::new());
    let (r_facts, r_pos) = refusal.admit(Some(SESSION));
    assert_eq!(s1_pos, h_pos, "lockstep admissions agree");
    assert_eq!(r_pos, h_pos, "lockstep admissions agree");
    assert_eq!(
        shape_of(&h_facts),
        shape_of(&s1_facts),
        "lockstep facts agree"
    );
    assert_eq!(
        shape_of(&h_facts),
        shape_of(&r_facts),
        "lockstep facts agree"
    );
    healthy.observe(&healthy_key, h_facts, h_pos);
    healthy
        .coordinator
        .commit_batch(false)
        .expect("healthy observation commits");
    assert_eq!(healthy.coordinator.joint_capture().ledger().staged(), 1);
    assert_eq!(healthy.coordinator.joint_capture().ledger().census(), 1);
    let staged_bytes = healthy.coordinator.joint_capture().ledger().charged_bytes();
    assert!(staged_bytes > 0, "the staged call charges owner bytes");
    let staged_delta = healthy.pool_charged() - healthy_reg;
    let table_prepay =
        staged_delta - REDUCER_BASE_CHARGE - (staged_bytes as usize + OWNED_ALLOCATION_PADDING);
    assert!(table_prepay > 0, "the first stage prepays the owner table");
    s1.observe(&s1_key, s1_facts, s1_pos);
    let s1_pre = s1.pool_charged();
    let s1_observations_before = s1.coordinator.registry().joint_observations(7);
    let ((), s1_peak, s1_allocs, s1_requested) = crate::test_alloc::counted_peak_during(|| {
        s1.coordinator
            .commit_batch(false)
            .expect("direct observation commits");
    });
    assert!(!s1_peak.incomplete);
    let s1_pool_delta = s1.pool_charged() - s1_pre;
    // The direct commit mints its key-use assoc into the shared
    // owner ledger, prepaying the same table the stage would: the
    // refusal pin must clear the reducer base plus transition
    // growth while sitting below the prepay the assoc took here.
    let s1_assoc_bytes = s1.coordinator.joint_capture().ledger().charged_bytes();
    assert!(s1_assoc_bytes > 0, "the direct commit mints its assoc");
    assert_eq!(s1.coordinator.joint_capture().ledger().census(), 1);
    let s1_keyuse = s1.coordinator.registry().keyuse_for_test();
    assert_eq!(s1_keyuse.open().len(), 1, "the assoc opens live");
    assert_eq!(s1_keyuse.refused_opens().len(), 0);
    let headroom =
        s1_pool_delta - table_prepay - (s1_assoc_bytes as usize + OWNED_ALLOCATION_PADDING);
    assert!(headroom > 0, "the direct commit needs non-prepay pool");
    assert!(
        headroom < table_prepay,
        "the pinned headroom sits below the table prepay"
    );
    let refusal_base = refusal.pool_charged();
    refusal
        .coordinator
        .registry_mut()
        .reference_semantic_resource_limit(refusal_base + registration_delta + headroom);
    let refusal_id = RegistryInstanceId::from_raw(0);
    let refusal_key = refusal.register(true, 101, 1, refusal_id);
    let refusal_reg = refusal.pool_charged();
    assert_eq!(
        refusal_reg - refusal_base,
        registration_delta,
        "twin registration replays exactly"
    );
    refusal.observe(&refusal_key, r_facts, r_pos);
    let r_pre = refusal.pool_charged();
    assert_eq!(
        r_pre, refusal_reg,
        "observe stages no pool bytes before the commit"
    );
    let r_observations_before = refusal.coordinator.registry().joint_observations(7);
    assert_eq!(
        r_observations_before, s1_observations_before,
        "no seal delivered: both twins start unavailable, never invented"
    );
    let refused_before = refusal
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .refused;
    let ((), r_peak, r_allocs, r_requested) = crate::test_alloc::counted_peak_during(|| {
        refusal
            .coordinator
            .commit_batch(false)
            .expect("the refused stage commits gracefully");
    });
    assert!(!r_peak.incomplete);
    let r_post = refusal.pool_charged();
    let refused_after = refusal
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .refused;
    println!(
        "H3_MEM_BELOW_PREPAY {{\"registration_delta\": {registration_delta}, \
         \"staged_bytes\": {staged_bytes}, \"table_prepay\": {table_prepay}, \
         \"s1_pool_delta\": {s1_pool_delta}, \"s1_assoc_bytes\": {s1_assoc_bytes}, \
         \"s1_allocs\": {s1_allocs}, \"s1_requested\": {s1_requested}, \
         \"s1_live\": {}, \"headroom\": {headroom}, \
         \"r_pool_delta\": {}, \"r_allocs\": {r_allocs}, \
         \"r_requested\": {r_requested}, \"r_live\": {}, \
         \"refused_delta\": {}, \"fallback\": {}, \"census\": {}, \
         \"staged\": {}, \"charged\": {}}}",
        s1_peak.live_bytes,
        r_post - r_pre,
        r_peak.live_bytes,
        refused_after - refused_before,
        refusal.coordinator.registry().joint_direct_fallback(),
        refusal.coordinator.joint_capture().ledger().census(),
        refusal.coordinator.joint_capture().ledger().staged(),
        refusal.coordinator.joint_capture().ledger().charged_bytes(),
    );
    assert_eq!(
        refusal.coordinator.registry().joint_direct_fallback(),
        1,
        "Full fires exactly once at the staging refusal point"
    );
    assert_eq!(
        refusal
            .coordinator
            .registry()
            .feed_mode_for_test(refusal_id),
        Some(FeedMode::S1Only),
        "ordered fallback degrades the feed to S1Only"
    );
    assert_eq!(
        refusal.coordinator.joint_capture().ledger().census(),
        0,
        "the refused stage holds no census"
    );
    assert_eq!(
        refusal.coordinator.joint_capture().ledger().staged(),
        0,
        "the refused stage holds no staged roles"
    );
    assert_eq!(
        refusal.coordinator.joint_capture().ledger().charged_bytes(),
        0,
        "the refused ledger contacts charge no bytes"
    );
    assert_eq!(
        r_post - r_pre,
        headroom,
        "the refused commit moves exactly the non-prepay delta"
    );
    assert_eq!(
        refused_after - refused_before,
        2,
        "the stage and the assoc mint each refuse the prepay once"
    );
    assert_s1_equal(refusal.reducer(refusal_id), s1.reducer(s1_id));
    assert_eq!(
        refusal.reducer(refusal_id).calls(),
        1,
        "the fallback reduces the refused call S1-direct"
    );
    let r_keyuse = refusal.coordinator.registry().keyuse_for_test();
    assert_eq!(
        r_keyuse.open().len(),
        0,
        "the refused assoc opens nothing live"
    );
    assert_eq!(
        r_keyuse.refused_opens().len(),
        1,
        "the refused assoc lands exactly one refused row"
    );
    assert_fallback_counts_only(
        refusal.coordinator.registry().joint_observations(7),
        &r_observations_before,
        1,
    );
    assert_no_birth_counts_only(
        s1.coordinator.registry().joint_observations(7),
        &s1_observations_before,
        1,
    );
    for pipeline in [healthy, s1, refusal] {
        let registry = pipeline.coordinator.registry();
        let reserve = registry.semantic_storage_reserver();
        let limit = registry.semantic_resource_snapshot().limit_bytes;
        assert_semantic_pool_refunded_after_drop(pipeline, reserve, limit);
    }
}

/// Mixed H8-open census via adapter ingest, with N15 at capacity: 1000
/// H8Open charges plus 24 genuine adapter-collected raw quants (each
/// joined by its staged payload) fill the owner's 1024 census with
/// mixed roles. At capacity, an N15 sourced mint still accounts through
/// the owner (the assoc joins its staged operation, census flat), while
/// a sourceless mint refuses Full allocating nothing.
#[test]
fn joint_capture_owner_mixed_census_with_n15_at_capacity() {
    use crate::attach::SessionDrainProducers;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::{OWNED_ALLOCATION_PADDING, SemanticResourcePool};
    use crate::semantics_objects::journal::LedgerRefusal;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawJointQuantum};

    let rows = publish_object_descriptors();
    assert!(verify_object_descriptors(&rows));
    let domain = NativeDomainId::mint();
    let events = EventsDomain::test_standin(0xf202);
    let producers = SessionDrainProducers::test_pair(domain, events.clone());
    let pool = SemanticResourcePool::default();
    let base = pool.snapshot().charged_bytes;
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let fault = SteadyFaultCell(7);
    owner
        .ledger_mut()
        .charge_h8open(0, 8)
        .expect("H8Open charges");
    // First charge prepays the fixed table once (measured, never
    // hardcoded); the rest add exactly their own leases.
    let pool_after_first = pool.snapshot().charged_bytes;
    let table_prepay = pool_after_first - base - (8 + OWNED_ALLOCATION_PADDING);
    assert!(table_prepay > 0, "the first charge prepays the table");
    for ordinal in 1..4072 {
        owner
            .ledger_mut()
            .charge_h8open(ordinal, 8)
            .expect("H8Open charges");
    }
    assert_eq!(owner.ledger().census(), 4072);
    let pool_after_h8 = pool.snapshot().charged_bytes;
    assert_eq!(
        pool_after_h8 - pool_after_first,
        4071 * (8 + OWNED_ALLOCATION_PADDING),
        "each further H8Open adds exactly its pool lease"
    );
    let mut staged_origins = Vec::new();
    for sequence in 1..=24u64 {
        let pool_before_quantum = pool.snapshot().charged_bytes;
        let begin = begin_bytes(1, sequence, function_id("C_Sign"), 0);
        let end = end_bytes_absent(&begin, 0, ENTRY_NS + 100 + sequence);
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::records([begin.to_vec(), end.to_vec()], 2),
            events.clone(),
        );
        // The quantum drops (refunding its collection scratch)
        // before the staged charge lands: retained per quantum is
        // exactly the raw lease plus the staged lease.
        let origin = {
            let quantum = RawJointQuantum::collect_with_adapter(
                &mut drain,
                &rows,
                2,
                &fault,
                &producers,
                |bytes| pool.reserve(bytes),
                owner.adapter_mut(),
            )
            .expect("a genuine quantum collects through the owner's adapter");
            let (h0, _) = quantum
                .h0_input(producers.native_domain(), 2)
                .expect("the completed quantum lends its H0 input");
            h0.iter()
                .find_map(|record| record.joint_resource)
                .expect("the completed END projects a genuine adapter origin")
        };
        let staged = owner
            .ledger_mut()
            .charge_collected(producers.native_domain(), sequence, 300, Some(&origin))
            .expect("the staged payload joins its raw operation");
        staged_origins.push((sequence, staged));
        assert_eq!(
            pool.snapshot().charged_bytes - pool_before_quantum,
            OWNED_ALLOCATION_PADDING + (300 + OWNED_ALLOCATION_PADDING),
            "quantum {sequence} retains exactly its raw plus staged leases"
        );
    }
    // Each quantum above retained exactly its raw plus staged
    // leases (collection scratch refunded at quantum drop): the
    // total carries exactly the 24 uniform quants over H8Open.
    let mixed_pool = pool.snapshot().charged_bytes;
    assert_eq!(
        mixed_pool - pool_after_h8,
        24 * (OWNED_ALLOCATION_PADDING + (300 + OWNED_ALLOCATION_PADDING)),
        "the pool carries exactly the 24 quantum roles over the H8Open base"
    );
    assert_eq!(
        owner.ledger().census(),
        4096,
        "4072 H8Open plus 24 joined raw operations fill the census"
    );
    assert_eq!(owner.ledger().staged(), 24);
    let mixed_bytes = 4072 * 8 + 24 * 300;
    assert_eq!(owner.ledger().charged_bytes(), mixed_bytes);
    // N15 at capacity: the sourced assoc mint joins its staged
    // operation (no new slot), crediting the staged bytes it will
    // release right after — at-capacity replay still accounts.
    let (ticket, source) = &staged_origins[0];
    let assoc = owner
        .ledger_mut()
        .mint_keyassoc_from_stage(24, Some(source))
        .expect("at-capacity N15 mint joins through the owner");
    assert_eq!(owner.ledger().census(), 4096, "the join keeps census flat");
    assert_eq!(
        pool.snapshot().charged_bytes - mixed_pool,
        24 + OWNED_ALLOCATION_PADDING,
        "the joined assoc takes exactly its own pool lease"
    );
    owner
        .ledger_mut()
        .release_collected(producers.native_domain(), *ticket);
    assert_eq!(owner.ledger().staged(), 23);
    assert_eq!(
        owner.ledger().census(),
        4096,
        "the assoc holds its operation"
    );
    owner.ledger_mut().release_keyassoc(assoc);
    assert_eq!(
        owner.ledger().census(),
        4096,
        "the raw role still holds its operation"
    );
    // Sourceless mint at capacity refuses Full allocating nothing.
    let pool_before_refusal = pool.snapshot().charged_bytes;
    let bytes_before_refusal = owner.ledger().charged_bytes();
    let (result, peak, allocs, requested) =
        crate::test_alloc::counted_peak_during(|| owner.ledger_mut().mint_keyassoc(24));
    assert!(
        matches!(result, Err(LedgerRefusal::Full)),
        "a sourceless mint at capacity refuses Full"
    );
    assert!(!peak.incomplete);
    assert_eq!((peak.live_bytes, peak.peak_bytes), (0, 0));
    assert_eq!((allocs, requested), (0, 0));
    assert_eq!(owner.ledger().census(), 4096);
    assert_eq!(owner.ledger().charged_bytes(), bytes_before_refusal);
    assert_eq!(
        pool.snapshot().charged_bytes,
        pool_before_refusal,
        "the refused mint moves no pool bytes"
    );
}

/// Pipeline S1-precharge refusal through the owner: two staged heads,
/// one seal each. The calibration scene (default pool limit) replays
/// both seals green and measures the pool right after the first
/// replay; the tight scene pins the pool limit exactly there. Its
/// first seal replays identically (healthy twin); its second seal's
/// S1 growth (an open-binding charge over a full pool) refuses — the
/// head disposes as history, the feed stays Joint, live S1
/// invalidates with its terminals teed (the open row closes instead
/// of sticking), and the staged charge releases to the owner.
#[test]
fn joint_capture_owner_seal_replay_resource_refusal_disposes_head_keeps_joint() {
    use crate::discovery::caller_registry::OsProcessSource;
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;

    struct Scene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        scene: JointScene,
        caller: CallerId,
        key: InstanceKey,
        id: RegistryInstanceId,
        positions: Vec<u64>,
    }

    impl Scene {
        fn joint() -> Self {
            let mut coordinator = InventoryCoordinator::new(
                crate::attach::Scope::Pid(std::process::id()),
                crate::discovery::hooks::HookRegistry::builtin(),
                Vec::new(),
                vec![],
                OsProcessSource,
                RegistryLimits::new(16, 16, 16, 1024, 1024, 16).expect("generous limits"),
            )
            .expect("coordinator builds");
            let scene = JointScene::new();
            let bootstrap = scene.bootstrap();
            let module = ModuleKey::Known {
                identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 2, 3),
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
                "registration selects Joint"
            );
            Self {
                coordinator,
                scene,
                caller,
                key,
                id,
                positions: Vec::new(),
            }
        }

        fn pool(&self) -> crate::semantics_edge::resources::SemanticResourceSnapshot {
            self.coordinator.registry().semantic_resource_snapshot()
        }

        fn stage_shape(&mut self, shape: &ShapedS1) {
            let admitted = admit_call_input(&mut self.scene, shape);
            self.scene
                .adapter
                .attest_key(&admitted)
                .expect("call attests");
            let (facts, position) = (admitted.s1_facts().clone(), admitted.h0_ordinal());
            self.coordinator.registry_mut().observe_instance_semantic(
                AdmittedInstanceCall::scripted(self.key.clone(), self.caller, position, facts),
            );
            self.coordinator.commit_batch(false).expect("stage commits");
            self.positions.push(position);
        }

        fn seal_staged(&mut self, shape: &ShapedS1, position: u64) -> SealSuccess {
            ingest_call(&mut self.scene, shape, position);
            let seal = self.scene.seal().expect("quantum seals");
            assert_eq!(seal.prefix.settled().len(), 1, "one call settles");
            seal
        }

        fn deliver(&mut self, seal: &SealSuccess) -> SealApplyOutcome {
            let model = &self.scene.model;
            self.coordinator
                .deliver_joint_seal_through_owner(self.id, seal, model)
        }
    }

    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let mut shape2 = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    shape2.session = Some(SESSION + 100);
    // Calibration (default limit): both seals replay green; measure
    // the pool AND its transient peak right after the first replay.
    // The pinned limit is the first replay's own peak: head 1 fits
    // exactly (healthy twin), while head 2 — a fresh session needing
    // a new open binding plus active machine — cannot.
    let mut healthy = Scene::joint();
    healthy.stage_shape(&shape);
    healthy.stage_shape(&shape2);
    assert_eq!(healthy.coordinator.joint_capture().ledger().staged(), 2);
    let seal1 = healthy.seal_staged(&shape, healthy.positions[0]);
    assert_eq!(
        healthy.deliver(&seal1),
        SealApplyOutcome::ReplayedOne,
        "calibration replays head 1"
    );
    let tight_limit = healthy.pool().peak_charged_bytes;
    let after_head1 = healthy.pool().charged_bytes;
    println!(
        "H3_MEM_S1_REFUSAL_CALIBRATION {{\"after_head1\": {after_head1}, \
         \"peak_head1\": {tight_limit}, \
         \"transient_conservatism\": {}}}",
        tight_limit - after_head1
    );
    assert_eq!(healthy.coordinator.joint_capture().ledger().staged(), 1);
    let seal2 = healthy.seal_staged(&shape2, healthy.positions[1]);
    assert_eq!(
        healthy.deliver(&seal2),
        SealApplyOutcome::ReplayedOne,
        "calibration replays head 2: the tight refusal is pool-caused"
    );
    assert_eq!(healthy.coordinator.joint_capture().ledger().staged(), 0);
    // Tight scene: same two heads, pool pinned at head 1's own peak.
    let mut tight = Scene::joint();
    tight
        .coordinator
        .registry_mut()
        .reference_semantic_resource_limit(tight_limit);
    tight.stage_shape(&shape);
    tight.stage_shape(&shape2);
    assert_eq!(tight.coordinator.joint_capture().ledger().staged(), 2);
    let seal1 = tight.seal_staged(&shape, tight.positions[0]);
    assert_eq!(
        tight.deliver(&seal1),
        SealApplyOutcome::ReplayedOne,
        "the first seal replays under the pinned limit (healthy twin)"
    );
    assert_eq!(tight.pool().charged_bytes, after_head1);
    assert_eq!(tight.coordinator.joint_capture().ledger().staged(), 1);
    assert_eq!(
        tight.coordinator.registry().keyuse_for_test().open().len(),
        1,
        "head 1's open is live when head 2 replays"
    );
    let refused_before = tight.pool().refused;
    let seal2 = tight.seal_staged(&shape2, tight.positions[1]);
    assert_eq!(
        tight.deliver(&seal2),
        SealApplyOutcome::ResourceRefused,
        "head 2's S1 growth over a full pool refuses"
    );
    assert_eq!(tight.pool().refused, refused_before + 1);
    assert_eq!(
        tight.coordinator.registry().feed_mode_for_test(tight.id),
        Some(FeedMode::Joint),
        "refusal keeps the feed Joint for later seals"
    );
    let record = tight
        .coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.id == tight.id)
        .expect("edge retained");
    assert_eq!(record.feed.staged_len(), 0, "the head disposed");
    assert_eq!(record.feed.history_disposed(), 1);
    assert_eq!(
        record.semantics.as_ref().expect("reducer kept").calls(),
        1,
        "only head 1 reduced"
    );
    assert!(
        !record
            .semantics
            .as_ref()
            .expect("reducer kept")
            .has_live_operations(),
        "refusal invalidates live S1"
    );
    assert!(
        tight
            .coordinator
            .registry()
            .keyuse_for_test()
            .open()
            .is_empty(),
        "the invalidated open's terminal teed through: no stuck open"
    );
    assert_eq!(tight.coordinator.joint_capture().ledger().staged(), 0);
    assert!(
        tight.pool().charged_bytes <= tight_limit,
        "the refused replay grows nothing"
    );
}

/// OD33/R-50: `object_observations` on an attachment with no linked
/// journal producer reports `unavailable` with the frozen reason
/// `journal_unavailable`. The Rust table and the frozen schema enum
/// carry it together (`key_operation_schema_contract` pins the sets
/// equal); `bootstrap_unavailable` keeps its 0.6.0 meaning (journal
/// linked, no birth yet).
#[test]
fn reason_enum_pins_journal_unavailable() {
    assert!(
        crate::key_operation_projection::REASON_LABELS.contains(&"journal_unavailable"),
        "REASON_LABELS must carry journal_unavailable"
    );
    assert!(
        crate::key_operation_projection::REASON_LABELS.contains(&"bootstrap_unavailable"),
        "bootstrap_unavailable keeps its 0.6.0 meaning"
    );
    // Ruled contract: retained evidence with no live Joint feed is
    // partial with the named live_joint_feed_absent reason, carried
    // by the Rust table and the frozen schema enum together.
    assert!(
        crate::key_operation_projection::REASON_LABELS.contains(&"live_joint_feed_absent"),
        "REASON_LABELS must carry live_joint_feed_absent"
    );
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("docs/schema/inventory-v1-object-observations.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let reasons: Vec<&str> = schema["properties"]["reason"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(
        reasons.contains(&"journal_unavailable"),
        "frozen schema enum must carry journal_unavailable"
    );
    assert!(
        reasons.contains(&"bootstrap_unavailable"),
        "frozen schema enum keeps bootstrap_unavailable"
    );
    assert!(
        reasons.contains(&"live_joint_feed_absent"),
        "frozen schema enum must carry live_joint_feed_absent"
    );
}

/// OD33/R-50: with no Joint feed and no linked journal producer, the
/// producer mapping reports `unavailable` with `journal_unavailable`;
/// linked without births keeps `bootstrap_unavailable`. Status stays
/// unavailable either way; rows stay empty.
#[test]
fn producer_commit_without_linked_journal_reports_journal_unavailable() {
    use crate::key_operation_projection::producer::commit_with_journal_linked;
    let fresh = JointStaging::select_s1_only();
    let empty_model = JointScene::new().model.project();
    let empty_keyuse = KeyUseReducer::new();
    let empty_folded =
        crate::discovery::caller_registry::instance_input::FoldedJointEvidence::default();
    let unlinked = commit_with_journal_linked(
        1,
        &[&fresh],
        &empty_model,
        &empty_keyuse,
        &empty_folded,
        false,
    );
    assert_eq!(unlinked.status, ObsStatus::Unavailable);
    assert_eq!(unlinked.reason, "journal_unavailable");
    assert!(unlinked.key_operations.is_empty());
    assert!(unlinked.unknown_key_operations.is_empty());
    let linked = commit_with_journal_linked(
        2,
        &[&fresh],
        &empty_model,
        &empty_keyuse,
        &empty_folded,
        true,
    );
    assert_eq!(linked.status, ObsStatus::Unavailable);
    assert_eq!(
        linked.reason, "bootstrap_unavailable",
        "linked without births keeps its 0.6.0 meaning"
    );
}
