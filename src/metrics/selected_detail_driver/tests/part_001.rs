use super::super::counter_collector::{
    CounterCell, CounterCollector, CounterHealth, CounterLimits, CounterObservation,
    CounterRead, CounterRow, ReadReservation, ReadWindow,
};
use super::super::selected_detail::{BanksBroad, verify_reserve_inputs};
use super::k0_fixtures::{
    k0_clean, k0_stage, limits_consistent, limits_with_rvs, scripted_read_consistent,
    scripted_read_with_rvs, stage_single_provider, window_of,
};
use super::*;
use crate::attach::counter_banks::tests::{stage_toggle_banks, toggle_provider};
use crate::discovery::identity::PinnedObjectId;
use crate::inventory_promotion::lifecycle::{
    SelectedActivationBinding, scripted_promotion_view_for_test,
    scripted_promotion_view_with_baseline_for_test,
};
use crate::inventory_promotion::{
    CaptureId, Promoter, PromotionCancel, PromotionEnd, PromotionRefusal, PromotionRequest,
    PromotionRequestError, PromotionState, PromotionView, SelectedEndpointReceipt,
    ViewRevision,
};
use crate::plan::Slot;
use crate::semantics_edge::resources::SemanticResourcePool;
use p11scope_ebpf_common::{CountStats, RvKey, SlotStats, TimestampStats};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

const BROAD_GENERATION: u64 = 7;

fn test_pool() -> SemanticResourcePool {
    SemanticResourcePool::reference_limit(64 * 1024 * 1024)
}

fn limits_for(plan: &AttachPlan) -> CounterLimits {
    CounterLimits {
        rows: plan.slots.len(),
        rv_keys: 0,
    }
}

/// A real validated-shape read over `plan`: every row folded from
/// explicit per-CPU cells through the genuine `CounterRow::fold`,
/// packed through the genuine `CounterRead::new`. `counts`
/// parallels `plan.slots`: (entered, returned, errors).
fn scripted_read(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
) -> CounterRead {
    assert_eq!(
        counts.len(),
        plan.slots.len(),
        "one explicit sample per plan slot"
    );
    let mut rows = Vec::with_capacity(plan.slots.len());
    let held_counts: Vec<CountStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| CountStats {
            entered,
            returned,
            errors,
        })
        .collect();
    let held_timestamps: Vec<TimestampStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| TimestampStats {
            entered,
            returned,
            errors,
            total_ns: 10 * returned,
            max_ns: u64::from(returned != 0) * 10,
        })
        .collect();
    let held_latency: Vec<SlotStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| SlotStats {
            entered,
            returned,
            errors,
            total_ns: 10 * returned,
            max_ns: u64::from(returned != 0) * 10,
            buckets: [0; 32],
        })
        .collect();
    for (slot, index) in plan.slots.iter().zip(0..) {
        let cells: Vec<CounterCell<'_>> = match mode {
            CounterMode::Counts => {
                vec![CounterCell::Counts(&held_counts[index])]
            }
            CounterMode::Timestamps => {
                vec![CounterCell::Timestamps(&held_timestamps[index])]
            }
            CounterMode::Latency => {
                vec![CounterCell::Latency(&held_latency[index])]
            }
        };
        rows.push(
            CounterRow::fold(slot, mode, cells, Vec::new(), limits_for(plan), 0)
                .expect("explicit cells fold"),
        );
    }
    let reservation =
        ReadReservation::reserve(rows.len(), 0, &pool.reserver()).expect("read reserves");
    CounterRead::new(
        generation,
        mode,
        window,
        Ok(rows),
        CounterHealth::default(),
        KernelEvidence::default(),
        reservation,
    )
    .expect("scripted read packs")
}

fn counts_for(plan: &AttachPlan, entered: u64, returned: u64) -> Vec<(u64, u64, u64)> {
    vec![(entered, returned, 0); plan.slots.len()]
}

/// Two provider files in one shared pin store, each with the same
/// endpoint offsets, so file identity — never the offset alone —
/// carries the distinction. Ids are read back after the merge,
/// never assumed.
struct MultiScene {
    _dir: tempfile::TempDir,
    objects: PinnedObjects,
    id_a: PinnedObjectId,
    id_b: PinnedObjectId,
    plan: AttachPlan,
    banks: crate::attach::counter_banks::CounterBanks,
    pool: SemanticResourcePool,
}

fn provider_slot(index: u32, object: PinnedObjectId, offset: u64, name: &str) -> Slot {
    Slot {
        index,
        descriptor_index: 0,
        object,
        object_path: "/multi-provider.so".into(),
        file_offset: offset,
        names: vec![name.into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[0],
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![],
    }
}

fn stage_two_providers(pool: SemanticResourcePool) -> MultiScene {
    let dir = tempfile::tempdir().unwrap();
    let path_a = toggle_provider(&dir, "provider-a.so", b"provider A bytes for driver");
    let path_b = toggle_provider(&dir, "provider-b.so", b"provider B bytes for driver");
    let mut objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path_a, None, 1, "digest-a");
    let other =
        crate::discovery::identity::test_fixture::real_scan_pin(&path_b, None, 1, "digest-b");
    assert!(
        objects.absorb(other).is_empty(),
        "two distinct files merge without skips"
    );
    let mut id_a = None;
    let mut id_b = None;
    for pin in objects.pinned() {
        if pin.path.ends_with("provider-a.so") {
            id_a = Some(pin.id);
        } else if pin.path.ends_with("provider-b.so") {
            id_b = Some(pin.id);
        }
    }
    let (id_a, id_b) = (id_a.unwrap(), id_b.unwrap());
    assert_ne!(id_a, id_b, "two files pin as two objects");
    let mut plan = AttachPlan::from_slots_with_policy(
        vec![
            provider_slot(0, id_a, 0x80, "C_Sign"),
            provider_slot(1, id_a, 0x90, "C_Verify"),
            provider_slot(2, id_b, 0x80, "C_Sign"),
            provider_slot(3, id_b, 0x90, "C_Verify"),
        ],
        crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        ),
    )
    .unwrap();
    let banks = stage_toggle_banks(&pool, &objects, &mut plan);
    MultiScene {
        _dir: dir,
        objects,
        id_a,
        id_b,
        plan,
        banks,
        pool,
    }
}

/// A proved request plus its preparation bundle, through the real
/// guards: `Promoter::request_with_endpoint` verifies the pair
/// against the immutable viewed frame, the pre-view baseline
/// batch genuinely derives the image baseline for the live
/// original, and the bundle carries scripted attach/convert
/// envelopes over the provider's real pinned subset.
struct PromotionScene {
    promoter: Promoter,
    request: PromotionRequest,
    bundle: crate::inventory_promotion::lifecycle::PreparationBundle,
}

fn promotion_scene(
    convert_plan: AttachPlan,
    convert_pins: PinnedObjects,
    required: PinnedObjectId,
    endpoint: Option<u64>,
    cookie: u64,
    exec_id: u64,
) -> PromotionScene {
    promotion_scene_with_required(
        convert_plan,
        convert_pins,
        BTreeMap::from([(required, BTreeSet::from([0]))]),
        endpoint,
        cookie,
        exec_id,
    )
}

fn promotion_scene_with_required(
    convert_plan: AttachPlan,
    convert_pins: PinnedObjects,
    required_map: BTreeMap<PinnedObjectId, BTreeSet<u32>>,
    endpoint: Option<u64>,
    cookie: u64,
    exec_id: u64,
) -> PromotionScene {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
    let view = scripted_promotion_view_with_baseline_for_test(
        pin.pid(),
        pin.start_time(),
        1,
        custody,
        cookie,
        exec_id,
    );
    let mut promoter = Promoter::new();
    assert!(promoter.enable(crate::inventory_promotion::CaptureId::new(11)));
    match endpoint {
        Some(offset) => {
            let receipt = crate::inventory_promotion::SelectedEndpointReceipt::new(
                view.revision(),
                offset,
            );
            promoter
                .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), receipt)
                .expect("exact pair with endpoint receipt queues");
        }
        None => {
            promoter
                .request(Arc::clone(&view), CallerId(3), ModuleId(5))
                .expect("exact legacy pair queues");
        }
    }
    let request = promoter.take_request().expect("mailbox holds it");
    let baseline = view
        .baseline()
        .expect("view carries its pre-view batch")
        .for_request(&request, &pin, 1)
        .expect("genuine baseline derivation");
    let bundle = crate::inventory_promotion::lifecycle::PreparationBundle {
        attach: crate::inventory_semantics::AttestedSubset::scripted(
            convert_plan.clone(),
            convert_pins.clone(),
            required_map.clone(),
        ),
        convert: crate::inventory_semantics::AttestedSubset::scripted(
            convert_plan,
            convert_pins,
            required_map,
        ),
        baseline,
        original: Arc::clone(&pin),
        parent: crate::attach::Scope::Pid(pin.pid()),
        backend: crate::attach::BackendSelection::Auto,
        window: crate::attach::capture::ReadWindow::new(
            1,
            Instant::now() + Duration::from_secs(30),
        )
        .expect("positive preparation window"),
    };
    PromotionScene {
        promoter,
        request,
        bundle,
    }
}

/// The convert envelope for one provider object: that provider's
/// broad slots verbatim, reindexed dense.
fn convert_for(plan: &AttachPlan, object: PinnedObjectId) -> AttachPlan {
    let mut slots: Vec<Slot> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == object)
        .cloned()
        .collect();
    for (index, slot) in slots.iter_mut().enumerate() {
        slot.index = index as u32;
    }
    AttachPlan::from_slots(slots)
}

/// Counting inner activation source: records every CAS attempt
/// through a shared counter. Production passes the genuine
/// minter; twins assert zero attempts on every pre-CAS path.
struct StubInner {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::inventory_promotion::lifecycle::NativeActivationSource for StubInner {
    fn activate(
        &mut self,
        _session: &crate::attach::Session,
        expected: &SelectedActivationBinding,
    ) -> Result<
        crate::inventory_promotion::lifecycle::NativeCasReceipt,
        crate::inventory_promotion::lifecycle::NativeActivationRefusal,
    > {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(crate::inventory_promotion::lifecycle::NativeCasReceipt::scripted(*expected))
    }
}

fn stub_source() -> (Box<StubInner>, Arc<std::sync::atomic::AtomicUsize>) {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
        Box::new(StubInner {
            calls: Arc::clone(&calls),
        }),
        calls,
    )
}

/// Genuine install capacity from a real (empty) coordinator: the
/// reservation/charge path is real; only the coordinator is
/// test-built.
fn capacity() -> PromotionInstallCapacity {
    let coordinator =
        crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
            crate::attach::Scope::Pid(std::process::id()),
            crate::discovery::hooks::HookRegistry::builtin(),
            Vec::new(),
            vec![],
            crate::discovery::caller_registry::OsProcessSource,
            crate::discovery::caller_registry::RegistryLimits::default_limits(),
        )
        .expect("test coordinator builds");
    coordinator
        .reserve_promotion_install()
        .expect("test capacity reserves")
}

/// Poll the driver until it emits an event or the bound lapses.
/// Twins rendezvous on emitted events, never on naked sleeps.
fn driver_poll_until(driver: &mut PromotionDriver, bound: Duration) -> Option<DriverEvent> {
    let deadline = Instant::now() + bound;
    let mut sink = std::io::sink();
    loop {
        if let Some(event) = driver.poll(&mut sink) {
            return Some(event);
        }
        assert!(
            Instant::now() < deadline,
            "driver emitted no event within the bound"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn broad_generation() -> NonZeroU64 {
    NonZeroU64::new(BROAD_GENERATION).unwrap()
}

fn expected_binding(
    domain: crate::attach::capture::NativeDomainId,
    generation: u64,
    cookie: u64,
    exec_id: u64,
) -> SelectedActivationBinding {
    SelectedActivationBinding::new(
        domain,
        generation,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id,
        },
    )
}

/// A scripted sealed lane over the scene's convert envelope plus
/// a scripted permit: reclaim-path scenes only (I4) — the lane
/// must dispose, never install.
fn scripted_lane_for(
    proved: &PromotionScene,
    binding: SelectedActivationBinding,
) -> crate::inventory_semantics::selected::ProvisionalSelectedLane {
    let shell = crate::inventory_semantics::AttestedSemanticLane::start(
        crate::inventory_semantics::AttestedSubset::scripted(
            proved.bundle.convert_subset().plan().clone(),
            proved.bundle.convert_subset().pins().clone(),
            proved.bundle.convert_subset().required().clone(),
        ),
        &crate::attach::Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("scripted subset forms a shell lane");
    let permit =
        crate::attach::selected_detailed::SelectedConstructionPermit::scripted_for_test(
            crate::events::EventsDomain::test_standin(0x70),
            Arc::clone(&proved.bundle.original),
            crate::attach::Scope::Pid(proved.bundle.original.pid()),
            binding.domain(),
            binding.image(),
            binding.generation(),
            proved.bundle.baseline.clone(),
        );
    crate::inventory_semantics::selected::ProvisionalSelectedLane::scripted_for_test(
        shell, permit,
    )
}

/// A posed install handoff over the scene's sealed lane for the
/// given binding: reclaim-path scenes only (I4) — the handoff
/// must dispose, never install.
fn scripted_pending_for(
    proved: &PromotionScene,
    binding: SelectedActivationBinding,
) -> crate::inventory_promotion::lifecycle::PendingInstall {
    use crate::inventory_promotion::lifecycle::{PendingInstall, SelectedActivationProof};
    let lane = scripted_lane_for(proved, binding);
    let proof = SelectedActivationProof::mint(
        &proved.request,
        binding,
        crate::inventory_promotion::lifecycle::NativeCasReceipt::scripted(binding),
    )
    .expect("matching receipt mints");
    PendingInstall::from_parts(proof, lane, capacity())
}

fn settled_failure() -> crate::inventory_promotion::lifecycle::PreparationOutcome {
    crate::inventory_promotion::lifecycle::PreparationOutcome::Failed(
        crate::attach::selected_detailed::SelectedPreparationFailure::scripted_settled(),
    )
}

#[test]
fn resolve_selection_matches_exactly_one_plan_slot_by_name() {
    // 6.15 stage 0 through the real invoked path: the CLI name
    // resolves against the LIVE plan's names — exactly one slot
    // or a named refusal, never first-match. An aliased slot
    // resolves as its whole group (the gate binds the slot, so
    // the report carries every name resolving there).
    let pool = test_pool();
    let scene = stage_single_provider(pool, 8);
    let scope = Scope::Pid(std::process::id());
    let resolved = resolve_selection("C_Toggle0007", &scene.plan, &scope, None)
        .expect("one live slot resolves");
    assert_eq!(resolved.slot, 7);
    assert_eq!(resolved.physical.object, scene.object);
    assert_eq!(resolved.physical.file_offset, 0x80 + 7 * 0x10);
    assert_eq!(resolved.names, vec!["C_Toggle0007".to_string()]);
    assert_eq!(resolved.original.pid(), std::process::id());

    let unknown = resolve_selection("C_NoSuchEndpoint", &scene.plan, &scope, None).unwrap_err();
    assert_eq!(unknown, SelectedDriverRefusal::EndpointUnknown);
    assert_eq!(unknown.name(), "endpoint_unknown");
    let empty = resolve_selection("", &scene.plan, &scope, None).unwrap_err();
    assert_eq!(empty, SelectedDriverRefusal::EndpointUnknown);

    let pool = test_pool();
    let multi = stage_two_providers(pool);
    let ambiguous = resolve_selection("C_Sign", &multi.plan, &scope, None).unwrap_err();
    assert_eq!(
        ambiguous,
        SelectedDriverRefusal::Promotion(PromotionRefusal::EndpointAmbiguous)
    );

    let mut aliased = multi.plan.clone();
    aliased.slots[0].names = vec!["C_Sign".into(), "C_SignAlias".into()];
    aliased.slots[0].aliased = true;
    aliased.slots.truncate(1);
    let grouped =
        resolve_selection("C_SignAlias", &aliased, &scope, None).expect("group resolves");
    assert_eq!(grouped.slot, 0);
    assert_eq!(grouped.names.len(), 2);
}

#[test]
fn resolve_selection_pins_pid_original_and_refuses_other_shapes() {
    // Only `--pid` (and the owned run child, which is a pid scope
    // too) resolves to one live original: the pin opens live and
    // re-checks liveness. Cgroup/system scopes cannot name one
    // original; a non-`Counters` plan is a topology refusal, never
    // an adaptation.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let live = resolve_selection(
        "C_Toggle0001",
        &scene.plan,
        &Scope::Pid(std::process::id()),
        None,
    )
    .expect("live pid pins");
    assert_eq!(live.original.pid(), std::process::id());

    let no_such = resolve_selection("C_Toggle0001", &scene.plan, &Scope::Pid(u32::MAX), None)
        .unwrap_err();
    assert_eq!(
        no_such,
        SelectedDriverRefusal::Promotion(PromotionRefusal::UnknownCaller)
    );
    let system =
        resolve_selection("C_Toggle0001", &scene.plan, &Scope::System, None).unwrap_err();
    assert_eq!(
        system,
        SelectedDriverRefusal::Promotion(PromotionRefusal::ScopeUnsupported)
    );
    let dir = tempfile::tempdir().unwrap();
    let held =
        std::sync::Arc::new(std::fs::File::open(dir.path()).expect("cgroup stand-in opens"));
    let cgroup = resolve_selection(
        "C_Toggle0001",
        &scene.plan,
        &Scope::Cgroup {
            id: 7,
            path: dir.path().to_path_buf(),
            dir: held,
        },
        None,
    )
    .unwrap_err();
    assert_eq!(
        cgroup,
        SelectedDriverRefusal::Promotion(PromotionRefusal::ScopeUnsupported)
    );
    let detailed = AttachPlan::from_slots(scene.plan.slots.clone());
    let topology = resolve_selection(
        "C_Toggle0001",
        &detailed,
        &Scope::Pid(std::process::id()),
        None,
    )
    .unwrap_err();
    assert_eq!(
        topology,
        SelectedDriverRefusal::Detail(SelectedDetailRefusal::BroadPlanTopology)
    );
}

#[test]
fn resolve_selection_resolves_an_owned_cgroup_original() {
    // An owned run beside its cgroup scope resolves to the owned
    // child: the pin opens on the direct child, never a descendant.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let dir = tempfile::tempdir().unwrap();
    let held =
        std::sync::Arc::new(std::fs::File::open(dir.path()).expect("cgroup stand-in opens"));
    let scope = Scope::Cgroup {
        id: 7,
        path: dir.path().to_path_buf(),
        dir: held,
    };
    let resolved = resolve_selection(
        "C_Toggle0001",
        &scene.plan,
        &scope,
        Some(std::process::id()),
    )
    .expect("an owned cgroup resolves its original");
    assert_eq!(resolved.original.pid(), std::process::id());
}

#[test]
fn resolve_selection_refuses_a_zero_owned_pid() {
    // Degenerate owned marker: pid 0 is no process, so the scope
    // refusal stands exactly as without an owner.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let dir = tempfile::tempdir().unwrap();
    let held =
        std::sync::Arc::new(std::fs::File::open(dir.path()).expect("cgroup stand-in opens"));
    let scope = Scope::Cgroup {
        id: 7,
        path: dir.path().to_path_buf(),
        dir: held,
    };
    let refused = resolve_selection("C_Toggle0001", &scene.plan, &scope, Some(0)).unwrap_err();
    assert_eq!(
        refused,
        SelectedDriverRefusal::Promotion(PromotionRefusal::ScopeUnsupported)
    );
}

#[test]
fn metrics_selection_stage_records_an_owned_cgroup_resolution() {
    // The stage records an owned-cgroup resolution like a PID one:
    // slot resolves, no refusal, and no raw PID publishes.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let dir = tempfile::tempdir().unwrap();
    let held =
        std::sync::Arc::new(std::fs::File::open(dir.path()).expect("cgroup stand-in opens"));
    let scope = Scope::Cgroup {
        id: 7,
        path: dir.path().to_path_buf(),
        dir: held,
    };
    let mut ledger = SelectionLedger::new();
    let resolved = run_metrics_selection_stage(
        "C_Toggle0002",
        &scene.plan,
        &scope,
        Some(std::process::id()),
        &mut ledger,
    )
    .expect("an owned cgroup resolves for the K0 window");
    assert_eq!(resolved.slot, 2);
    assert_eq!(resolved.original.pid(), std::process::id());
    let record = ledger.selection.as_ref().expect("selection records");
    assert_eq!(record.refusal, None, "resolution alone refuses nothing");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let resolved_record = composed["evidence"]["selected_detail"]["selection"]
        .as_object()
        .expect("resolved selection composes");
    assert!(
        resolved_record.get("original_pid").is_none(),
        "no raw PID publishes: {resolved_record:?}"
    );
}

#[test]
fn metrics_selection_stage_records_resolution_for_k0_window() {
    // The production metrics call-site through the real invoked
    // path: resolve genuinely and record the selection or its
    // named refusal. A resolution carries no refusal yet: the K0
    // open follows, and the close records the detail or its void.
    // The composer adds exactly one evidence object and touches
    // nothing else.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let scope = Scope::Pid(std::process::id());
    let mut ledger = SelectionLedger::new();
    let resolved =
        run_metrics_selection_stage("C_Toggle0002", &scene.plan, &scope, None, &mut ledger)
            .expect("live name resolves for the K0 window");
    assert_eq!(resolved.slot, 2);
    assert_eq!(
        resolved.original.pid(),
        std::process::id(),
        "the pin stays private with the resolution"
    );
    let record = ledger.selection.as_ref().expect("selection records");
    assert_eq!(record.endpoint, "C_Toggle0002");
    assert_eq!(record.slot, Some(2));
    assert_eq!(record.refusal, None, "resolution alone refuses nothing");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let resolved_record = composed["evidence"]["selected_detail"]["selection"]
        .as_object()
        .expect("resolved selection composes");
    assert!(
        resolved_record.get("original_pid").is_none(),
        "no raw PID publishes: {resolved_record:?}"
    );
    assert_eq!(
        resolved_record.len(),
        4,
        "resolved selection carries exactly its closed keys: {resolved_record:?}"
    );
    for key in ["endpoint", "slot", "file_offset", "names"] {
        assert!(
            resolved_record.contains_key(key),
            "resolved selection names {key}: {resolved_record:?}"
        );
    }

    let mut refused = SelectionLedger::new();
    let none =
        run_metrics_selection_stage("C_Missing", &scene.plan, &scope, None, &mut refused);
    assert!(none.is_none(), "unknown names resolve to nothing");
    let record = refused.selection.as_ref().expect("refusal records");
    assert_eq!(record.slot, None);
    assert_eq!(record.refusal, Some("endpoint_unknown"));

    let document = serde_json::json!({
        "schema": "p11scope/observed-profile/v3-metrics",
        "evidence": {"counter_collection": {"state": "COMPLETE"}},
    });
    let composed = with_selected_detail(document.clone(), &refused);
    assert_eq!(
        composed["schema"], document["schema"],
        "composer touches no existing key"
    );
    assert_eq!(
        composed["evidence"]["counter_collection"], document["evidence"]["counter_collection"],
        "existing evidence survives verbatim"
    );
    let section = &composed["evidence"]["selected_detail"];
    assert_eq!(
        section["selection"]["endpoint"],
        serde_json::json!("C_Missing")
    );
    assert_eq!(
        section["selection"]["refusal"],
        serde_json::json!("endpoint_unknown")
    );
    assert!(section["selection"].get("original_pid").is_none());
    let unresolved = section["selection"]
        .as_object()
        .expect("unresolved selection composes");
    assert_eq!(
        unresolved.len(),
        2,
        "unresolved selection carries exactly its closed keys: {unresolved:?}"
    );
    assert!(section.get("lineage").is_none());
    assert!(section.get("aggregate").is_none());
    assert!(section.get("detail").is_none());
}

#[test]
fn selection_outcome_reports_the_recorded_attempt_for_text() {
    // The host's plain-text handle: nothing before any attempt,
    // the endpoint plus its refusal (or live resolution) after.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let scope = Scope::Pid(std::process::id());
    let mut ledger = SelectionLedger::new();
    assert_eq!(ledger.selection_outcome(), None, "no attempt yet");
    let resolved =
        run_metrics_selection_stage("C_Toggle0002", &scene.plan, &scope, None, &mut ledger)
            .expect("live name resolves");
    assert_eq!(resolved.slot, 2);
    assert_eq!(
        ledger.selection_outcome(),
        Some(("C_Toggle0002", None)),
        "a live resolution refuses nothing"
    );
    let mut refused = SelectionLedger::new();
    let none =
        run_metrics_selection_stage("C_Missing", &scene.plan, &scope, None, &mut refused);
    assert!(none.is_none(), "unknown names resolve to nothing");
    assert_eq!(
        refused.selection_outcome(),
        Some(("C_Missing", Some("endpoint_unknown"))),
        "the named refusal is readable for text"
    );
}

/// A ledger holding a used selection record plus a detail product.
fn closed_ledger(endpoint: &str, detail: serde_json::Value) -> SelectionLedger {
    let mut ledger = SelectionLedger::new();
    ledger.selection = Some(SelectionRecord {
        endpoint: endpoint.to_string(),
        slot: Some(2),
        file_offset: Some(0x40),
        names: vec![endpoint.to_string()],
        refusal: None,
    });
    ledger.detail = Some(detail);
    ledger
}

/// CLI text: a cleanly closed detail window reports its endpoint
/// with the returned/error totals for the report's Selected line.
#[test]
fn selection_closed_detail_totals_report_endpoint_and_counts() {
    let ledger = closed_ledger(
        "C_Sign",
        serde_json::json!({"rows": [{"returned": 2u64, "errors": 0u64}]}),
    );
    assert_eq!(
        ledger.closed_detail_totals(),
        Some(("C_Sign", 2, 0)),
        "endpoint plus window totals"
    );
    let multi = closed_ledger(
        "C_Decrypt",
        serde_json::json!({"rows": [
            {"returned": 3u64, "errors": 1u64},
            {"returned": 4u64, "errors": 2u64},
        ]}),
    );
    assert_eq!(
        multi.closed_detail_totals(),
        Some(("C_Decrypt", 7, 3)),
        "rows sum across the window"
    );
}

/// CLI text: anything but a cleanly closed detail yields no
/// Selected line — a refusal, a missing detail, or rows that do
/// not parse as counters.
#[test]
fn selection_closed_detail_totals_absent_without_clean_detail() {
    assert_eq!(
        SelectionLedger::new().closed_detail_totals(),
        None,
        "no attempt"
    );
    let mut refused = closed_ledger(
        "C_Sign",
        serde_json::json!({"rows": [{"returned": 2u64, "errors": 0u64}]}),
    );
    refused.mark_selection_refused("caller_changed");
    assert_eq!(
        refused.closed_detail_totals(),
        None,
        "a voided window stays silent in the report"
    );
    let mut no_detail = closed_ledger("C_Sign", serde_json::json!({}));
    no_detail.detail = None;
    assert_eq!(no_detail.closed_detail_totals(), None, "no detail product");
    for detail in [
        serde_json::json!({"rows": [{"returned": "two", "errors": 0u64}]}),
        serde_json::json!({"rows": [{"errors": 0u64}]}),
        serde_json::json!({"rows": "C_Sign"}),
        serde_json::json!({}),
    ] {
        assert_eq!(
            closed_ledger("C_Sign", detail).closed_detail_totals(),
            None,
            "unparsable rows fail closed"
        );
    }
}

/// CLI text: the report's Selected line names the endpoint with
/// singular/plural counts and the clean close; the endpoint is
/// operator input, so controls escape.
#[test]
fn selection_closed_line_names_endpoint_counts_and_clean_close() {
    assert_eq!(
        format_selection_closed_line("C_Sign", 2, 0),
        "Selected C_Sign: 2 calls, 0 errors (detail window closed cleanly)"
    );
    assert_eq!(
        format_selection_closed_line("C_Verify", 1, 1),
        "Selected C_Verify: 1 call, 1 error (detail window closed cleanly)"
    );
    assert_eq!(
        format_selection_closed_line("C_X\nY", 1, 0),
        "Selected C_X\\nY: 1 call, 0 errors (detail window closed cleanly)"
    );
}
