
#[test]
fn native_semantic_unattested_overlap_stays_count_only() {
    let fixture = ProviderFixture::new();
    assert_eq!(fixture.subset().plan().slots.len(), 2);
    // A second physical provider publishes the same two targets. Selecting the
    // operator-attested first provider must not erase this unattested rival.
    let other = ProviderFixture::new();
    let mut pins = fixture.pins.clone();
    assert!(pins.absorb(other.pins.clone()).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    let first_object = fixture.pins.pinned().next().unwrap().id;
    let target_key = pins.raw_keys_for(first_object)[0];
    let mut rival = other.source(["C_SignInit", "C_Sign"]);
    rival.object = pins
        .id_for_manifest(rival.scanned.key, &rival.scanned.path)
        .unwrap();
    assert_ne!(rival.object, first_object);
    rival.entry_objects = vec![vec![first_object; 2]];
    rival.forward_verified = vec![vec![false; 2]];
    for entry in &mut rival.scanned.tables[0].entries {
        entry.object = target_key;
        entry.object_path = fixture.manifest.module_path.clone();
    }
    let path = fixture.write_manifest();
    let mut engine = engine_for_test(
        Vec::new(),
        vec![fixture.source(["C_SignInit", "C_Sign"]), rival],
        pins,
    );
    let before = engine.plan().clone();
    let prepared = prepare_attested_subset(&mut engine, &[path]);
    assert!(
        prepared.subset.is_none(),
        "attested selection cannot erase a rival or claim a complete affecting set"
    );
    assert_eq!(prepared.refusals, vec![SemanticRefusal::IncompleteProvider]);
    assert_eq!(engine.plan(), &before);
    assert_eq!(before.slots.len(), 2);
    assert_eq!(before.modules.len(), 2);
    assert!(before.slots.iter().all(|slot| slot.module_ids.len() == 2));
}

#[test]
fn native_semantic_provider_pin_must_equal_watched_pin() {
    let fixture = ProviderFixture::new();
    let domain = crate::attach::capture::NativeDomainId::mint();
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_ok()
    );
    let dependency = ProviderFixture::with_dependency();
    let subset = dependency.subset();
    let (retained, sides) = dependency.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| dependency.watched(id)
        )
        .is_err(),
        "a provider's table entry in a dependency cannot prove its own load instance"
    );
    // Byte-identical ELF and reused capture-local ID are not the held provider.
    let other = ProviderFixture::new();
    assert_eq!(
        fixture.pins.pinned().next().unwrap().id,
        other.pins.pinned().next().unwrap().id
    );
    assert_eq!(
        fixture.manifest.objects[0].identity,
        other.manifest.objects[0].identity
    );
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| other.watched(id)
        )
        .is_err(),
        "equal bytes/different inode and equal local ID cannot supply provider identity"
    );
    let subset = fixture.subset();
    let (retained, sides) = fixture.inputs(&subset);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.manifest.module_path)
        .unwrap()
        .set_len(1)
        .unwrap();
    assert!(
        seal_attached_subset_with(
            subset,
            domain,
            CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &sides,
            |id| fixture.watched(id)
        )
        .is_err(),
        "stale held pin"
    );
}

// ---- H3 Task 3: retained-custody caller bindings ----

use crate::attach::Scope;
use crate::attach::capture::{
    CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ExecCoverage,
    ExtendReceipt, NativeDomainId, ScopeCustody, WitnessBatch, WitnessRow,
};
use crate::discovery::caller_registry::{
    AdmissionState, CallerId, ImageAuthority, MappingState, ModuleInfo, ModuleKey, OsProcessSource,
    RegistryLimits,
};
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::inventory_coordinator::NativeBatch;
use crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingRefusal;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::instances::{MAX_INSTANCES, MAX_PENDING};
use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
use crate::discovery::native_binding::{BoundImage, NativeIdentity, UnboundReason};
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use crate::process::PidPin;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::HashMap;

/// Scripted cookie answers keyed by pid: the query travels through the
/// retained pin, the answer is programmed per domain. Queries are logged
/// so tests prove which domain's evidence actually decided.
#[derive(Default)]
struct ScriptedPidIdentity {
    answers: HashMap<(u32, NativeDomainId), CookieQuery>,
    queries: Vec<(u32, NativeDomainId)>,
}

impl NativeIdentity<PidPin> for ScriptedPidIdentity {
    fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        self.queries.push((pin.pid(), domain));
        self.answers
            .get(&(pin.pid(), domain))
            .cloned()
            .unwrap_or(CookieQuery::NoCookie)
    }
}

std::thread_local! {
    static SIGHT_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(1_005) };
}

fn sight_clock() -> Option<u64> {
    SIGHT_NS.with(|clock| Some(clock.get()))
}

fn set_sight(ns: u64) {
    SIGHT_NS.with(|clock| clock.set(ns));
}

struct BindingScene {
    coordinator: InventoryCoordinator<OsProcessSource>,
    identity: ScriptedPidIdentity,
    detailed: NativeDomainId,
    inventory: NativeDomainId,
    foreign: NativeDomainId,
    module: ModuleKey,
}

fn stage_witness_read(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    rows: Vec<WitnessRow>,
    at_ns: u64,
) {
    let batch = WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        files: Default::default(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    };
    coordinator.stage_native(NativeBatch::Witness(Box::new(batch)), identity, at_ns + 2);
}

fn stage_lifecycle_drain(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    at_ns: u64,
) {
    let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns);
    coordinator.stage_native(NativeBatch::Lifecycle(batch), identity, at_ns + 1);
}

impl BindingScene {
    fn new() -> Self {
        let mut coordinator = InventoryCoordinator::new(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let detailed = NativeDomainId::mint();
        let inventory = NativeDomainId::mint();
        let foreign = NativeDomainId::mint();
        for domain in [detailed, inventory, foreign] {
            coordinator.note_extend_receipt(
                &ExtendReceipt {
                    activated_roots: true,
                    exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                    ..ExtendReceipt::default()
                },
                crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
            );
        }
        coordinator.set_semantic_binding_clock(sight_clock);
        Self {
            coordinator,
            identity: ScriptedPidIdentity::default(),
            detailed,
            inventory,
            foreign,
            // Mapping-key consistency is what matters here, not the
            // filesystem: nonzero so the key is identifiable.
            module: ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777), None),
        }
    }

    fn admit(&mut self, pid: u32, at_ns: u64) -> CallerId {
        self.coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, at_ns)
            .unwrap()
    }

    fn map(&mut self, caller: CallerId, pid: u32, at_ns: u64) {
        let info = ModuleInfo {
            path: "/task3/provider.so".into(),
            key: self.module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("task3".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        };
        self.coordinator
            .registry_mut()
            .note_mapping(caller, pid, info, at_ns);
        self.coordinator.commit_batch(false).unwrap();
    }

    fn answer(&mut self, pid: u32, domain: NativeDomainId, ticket: u64) {
        self.identity.answers.insert(
            (pid, domain),
            CookieQuery::Cookie(DomainCookie::scripted(domain, ticket)),
        );
    }

    fn witness_read(&mut self, domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        stage_witness_read(coordinator, identity, domain, rows, at_ns);
    }

    fn drain(&mut self, domain: NativeDomainId, at_ns: u64) {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        stage_lifecycle_drain(coordinator, identity, domain, at_ns);
    }

    /// Rows, then both horizons, then publish: decided by return.
    fn bind_image(&mut self, domain: NativeDomainId, rows: Vec<(u64, u64, u32, u64)>, at_ns: u64) {
        let rows = rows
            .into_iter()
            .map(|(ticket, exec, tgid, t0)| {
                WitnessRow::scripted(
                    domain,
                    ticket,
                    exec,
                    AttachObjectId::scripted(0),
                    EndpointId(0),
                    tgid,
                    t0,
                )
            })
            .collect();
        self.witness_read(domain, rows, at_ns);
        self.drain(domain, at_ns + 10);
        self.witness_read(domain, Vec::new(), at_ns + 20);
        self.coordinator.commit_batch(false).unwrap();
    }

    fn bind(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> Result<(), SemanticBindingRefusal> {
        let Self {
            coordinator,
            identity,
            ..
        } = self;
        coordinator.bind_semantic_caller(caller, module.clone(), domain, image, identity)
    }

    fn detailed_queries(&self) -> usize {
        self.identity
            .queries
            .iter()
            .filter(|(_, domain)| *domain == self.detailed)
            .count()
    }
}

#[test]
fn native_semantic_domain_binding_uses_retained_custody() {
    assert_eq!(MAX_PENDING, 1_024, "one tick serves at most 1,024 targets");
    assert_eq!(
        MAX_INSTANCES, 4_096,
        "the default binding cap holds 4,096 callers"
    );
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let module = scene.module.clone();
    let (detailed, inventory, foreign) = (scene.detailed, scene.inventory, scene.foreign);
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mid = scene.coordinator.registry().module_id_for(&module).unwrap();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .edge(caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped,
        "complete mapping transaction first"
    );
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };

    // Equal numeric cookies in the Inventory producer never bridge: the
    // Detailed binding refuses with no Detailed image bound and no query.
    scene.answer(pid, inventory, 7);
    scene.bind_image(inventory, vec![(7, 1, pid, 100)], 1_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "Inventory-bound cookie 7 cannot satisfy a Detailed binding"
    );
    assert_eq!(
        scene.detailed_queries(),
        0,
        "no Detailed evidence was even consulted"
    );

    // An undecided Detailed row is not proof either: pending rows wait.
    scene.answer(pid, detailed, 7);
    let row = WitnessRow::scripted(
        detailed,
        7,
        1,
        AttachObjectId::scripted(0),
        EndpointId(0),
        pid,
        100,
    );
    scene.witness_read(detailed, vec![row], 2_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "pending Detailed rows are not a bound image"
    );

    // A foreign producer binding the same numeric cookie changes nothing.
    scene.answer(pid, foreign, 7);
    scene.bind_image(foreign, vec![(7, 1, pid, 100)], 3_000);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "foreign-bound cookie 7 cannot satisfy a Detailed binding"
    );

    // The Detailed domain's own decided image binds the correct caller.
    scene.drain(detailed, 2_010);
    scene.witness_read(detailed, Vec::new(), 2_020);
    scene.coordinator.commit_batch(false).unwrap();
    let before = scene.detailed_queries();
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert_eq!(
        scene.detailed_queries() - before,
        2,
        "sight, mapping read, re-sight: the mapping is bracketed by two fresh queries"
    );
    let bound = scene
        .coordinator
        .semantic_bindings()
        .get(caller)
        .expect("accepted binding is retained");
    assert_eq!(bound.caller(), caller);
    assert_eq!(bound.reference_single_provider_module(), &module);
    assert_eq!(bound.domain(), detailed);
    assert_eq!(bound.image(), image);

    // Re-proving reuses the one stable Arc: no second duplication.
    let stable = bound.pin();
    let before = scene.detailed_queries();
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert_eq!(
        scene.detailed_queries() - before,
        2,
        "reuse still requires fresh same-custody evidence"
    );
    assert!(
        Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(caller)
                .unwrap()
                .pin()
        ),
        "one stable Arc per accepted caller"
    );

    // A wrong physical target refuses: a fresh caller without a complete
    // mapping cannot bind at all, while the established binding wins over
    // a contradictory second module rather than misattributing its calls.
    let unmapped_child = OwnedStoppedChild::new();
    let unmapped = scene.admit(unmapped_child.id(), 70);
    scene.answer(unmapped_child.id(), detailed, 31);
    scene.bind_image(detailed, vec![(31, 1, unmapped_child.id(), 80)], 900);
    // Sight between admission and horizons so the mapping check decides.
    set_sight(905);
    assert_eq!(
        scene.bind(
            unmapped,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 31,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    assert_eq!(
        scene.bind(
            unmapped,
            &ModuleKey::Unidentified {
                path: "/task3/unknown.so".into()
            },
            detailed,
            ImageIdentity {
                task_cookie: 31,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    set_sight(1_005);
    let other = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 778), None);
    assert_eq!(
        scene.bind(caller, &other, detailed, image),
        Err(SemanticBindingRefusal::ModuleConflict)
    );
    assert_eq!(
        scene.bind(
            caller,
            &ModuleKey::Unidentified {
                path: "/task3/unknown.so".into()
            },
            detailed,
            image
        ),
        Err(SemanticBindingRefusal::ModuleConflict)
    );

    // Uncertainty refuses until the remap completes; the Arc survives.
    scene
        .coordinator
        .registry_mut()
        .note_member_unscanned(caller);
    scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::MappingIncomplete)
    );
    scene.map(caller, pid, 4_000);
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
    assert!(
        Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(caller)
                .unwrap()
                .pin()
        ),
        "remap recovery keeps the stable Arc"
    );

    // A stale caller refuses: the pid no longer names its incarnation, so
    // a reused pid number can never inherit the binding.
    let child = OwnedStoppedChild::new();
    let retired = scene.admit(child.id(), 200);
    scene.map(retired, child.id(), 210);
    scene.answer(child.id(), detailed, 21);
    scene.bind_image(detailed, vec![(21, 1, child.id(), 300)], 3_000);
    assert_eq!(
        scene.bind(
            retired,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 21,
                exec_id: 1
            }
        ),
        Ok(())
    );
    drop(child);
    scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        4_000,
    );
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        scene.coordinator.adapter().record(retired).unwrap().retired,
        "the reaped child retires"
    );
    assert_eq!(
        scene.bind(
            retired,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 21,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::NoLiveCaller)
    );

    // A new exec ends the old incarnation: the old caller refuses, the
    // successor binds only its own fresh image with a distinct Arc.
    scene.bind_image(detailed, vec![(7, 2, pid, 400)], 5_000);
    assert!(
        scene.coordinator.adapter().record(caller).unwrap().retired,
        "the later exec sequence retires the old incarnation"
    );
    let successor = scene.coordinator.adapter().live_id(pid).unwrap();
    assert_ne!(successor, caller);
    assert_eq!(
        scene.bind(caller, &module, detailed, image),
        Err(SemanticBindingRefusal::NoLiveCaller)
    );
    let image2 = ImageIdentity {
        task_cookie: 7,
        exec_id: 2,
    };
    scene.bind_image(detailed, vec![(7, 2, pid, 6_100)], 6_000);
    scene.map(successor, pid, 6_100);
    // The sighting must postdate the successor's admission but predate
    // its horizons, exactly like a production re-poll.
    set_sight(5_500);
    assert_eq!(scene.bind(successor, &module, detailed, image2), Ok(()));
    assert!(
        !Arc::ptr_eq(
            &stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(successor)
                .unwrap()
                .pin()
        ),
        "the successor incarnation holds distinct custody"
    );
    assert_eq!(
        scene.bind(successor, &module, detailed, image),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::ExecAmbiguous
        )),
        "a contradictory image cannot attach to the successor"
    );

    // The persistent cursor rotates fairly: five siblings plus the three
    // retained slots take turns, never a fixed prefix.
    let mut children = Vec::new();
    let mut siblings = Vec::new();
    for index in 0u64..5 {
        let child = OwnedStoppedChild::new();
        let sibling = scene.admit(child.id(), 7_000 + index);
        scene.map(sibling, child.id(), 7_100 + index);
        scene.answer(child.id(), detailed, 100 + index);
        children.push(child);
        siblings.push(sibling);
    }
    let rows = siblings
        .iter()
        .enumerate()
        .map(|(index, sibling)| {
            let pid = scene.coordinator.adapter().record(*sibling).unwrap().pid;
            (100 + index as u64, 1, pid, 7_200 + index as u64)
        })
        .collect();
    scene.bind_image(detailed, rows, 7_300);
    set_sight(7_100);
    for (index, sibling) in siblings.iter().enumerate() {
        assert_eq!(
            scene.bind(
                *sibling,
                &module,
                detailed,
                ImageIdentity {
                    task_cookie: 100 + index as u64,
                    exec_id: 1
                }
            ),
            Ok(())
        );
    }
    assert_eq!(scene.coordinator.semantic_bindings().len(), 8);
    let first: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    let second: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    let third: Vec<CallerId> = scene
        .coordinator
        .semantic_bindings_mut()
        .windowed(2)
        .iter()
        .map(|binding| binding.caller())
        .collect();
    assert_eq!(first, vec![caller, retired]);
    assert_eq!(third.len(), 2);
    assert_ne!(first, second, "the cursor advances past the first window");
    assert_ne!(second, third, "every window serves a fresh slice");
    for sibling in siblings.iter().copied() {
        assert!(
            scene.coordinator.semantic_bindings().get(sibling).is_some(),
            "rotation keeps the caller index exact"
        );
    }
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick()
            .len(),
        8,
        "one tick serves every accepted binding under the cap"
    );

    // The binding capacity refuses visibly without disturbing siblings.
    scene.coordinator.semantic_bindings_mut().reference_limit(8);
    let child = OwnedStoppedChild::new();
    let extra = scene.admit(child.id(), 8_000);
    scene.map(extra, child.id(), 8_100);
    scene.answer(child.id(), detailed, 200);
    scene.bind_image(detailed, vec![(200, 1, child.id(), 8_200)], 8_300);
    set_sight(8_100);
    assert_eq!(
        scene.bind(
            extra,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 200,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::Capacity)
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 8);
    children.push(child);

    // Refusal codes render for the audited path; pin every variant.
    let codes = [
        (SemanticBindingRefusal::NoLiveCaller, "no_live_caller"),
        (
            SemanticBindingRefusal::MappingIncomplete,
            "mapping_incomplete",
        ),
        (SemanticBindingRefusal::DomainConflict, "domain_conflict"),
        (SemanticBindingRefusal::ModuleConflict, "module_conflict"),
        (
            SemanticBindingRefusal::ImageUnproven(UnboundReason::ExecAmbiguous),
            UnboundReason::ExecAmbiguous.code(),
        ),
        (SemanticBindingRefusal::Capacity, "capacity"),
    ];
    for (refusal, code) in codes {
        assert_eq!(refusal.code(), code);
    }

    // Stale custody never refreshes on an old answer: flipping the
    // Detailed cookie refuses until the true proof returns, and the
    // recovered binding keeps its original Arc.
    let sibling = siblings[0];
    let sibling_pid = scene.coordinator.adapter().record(sibling).unwrap().pid;
    let sibling_stable = scene
        .coordinator
        .semantic_bindings()
        .get(sibling)
        .unwrap()
        .pin();
    set_sight(7_100);
    scene.answer(sibling_pid, detailed, 555);
    assert_eq!(
        scene.bind(
            sibling,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::ImageUnproven(
            UnboundReason::CookieMismatch
        ))
    );
    scene.answer(sibling_pid, detailed, 100);
    assert_eq!(
        scene.bind(
            sibling,
            &module,
            detailed,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1
            }
        ),
        Ok(())
    );
    assert!(
        Arc::ptr_eq(
            &sibling_stable,
            &scene
                .coordinator
                .semantic_bindings()
                .get(sibling)
                .unwrap()
                .pin()
        ),
        "refresh reuses the stable Arc"
    );
}

// ---- H3 Task 3: bounded pending ownership and lane shells ----

use crate::attach::BackendSelection;
use crate::inventory_semantics::{AttestedSemanticLane, LaneNegative, SemanticBatch};
use crate::semantic_capture::TickReport;

fn gap_subjects(scene: &BindingScene) -> Vec<String> {
    scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect()
}
