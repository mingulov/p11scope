
use super::super::KernelEvidence;
use super::super::counter_collector::{
    CounterCell, CounterCollector, CounterHealth, CounterIssue, CounterLimits,
    CounterObservation, CounterRow, ReadReservation, ReadWindow,
};
use super::*;
use crate::attach::counter_banks::tests::{
    stage_toggle_banks, toggle_object_plan, toggle_provider,
};
use crate::discovery::identity::PinnedObjectId;
use crate::inventory_promotion::lifecycle::{
    SelectedActivationBinding, scripted_promotion_view_with_baseline_for_test,
};
use crate::inventory_promotion::{Promoter, PromotionRequest};
use crate::plan::Slot;
use crate::semantics_edge::resources::SemanticResourcePool;
use p11scope_ebpf_common::{CountStats, SlotStats, TimestampStats};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const BROAD_GENERATION: u64 = 7;
const DETAIL_GENERATION: u64 = 9;
const SEQ_BEFORE: u64 = 41;
const SEQ_AFTER: u64 = 87;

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
/// explicit per-CPU cells through the genuine `CounterRow::fold`
/// (checked folds, per-plan-cell binding), packed through the
/// genuine `CounterRead::new` (charged storage, capacity checks).
/// `counts` parallels `plan.slots`: (entered, returned, errors).
fn scripted_read(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
) -> CounterRead {
    scripted_read_with_signals(
        pool,
        plan,
        generation,
        mode,
        counts,
        window,
        CounterHealth::default(),
        KernelEvidence::default(),
    )
}

/// [`scripted_read`] with explicit producer/kernel signals: the rows
/// stay valid while the health/kernel evidence varies, so bracket
/// twins offer reads with producer loss or cumulative kernel loss
/// signals.
#[allow(clippy::too_many_arguments)] // Test seam mirroring scripted_read plus the two signal inputs.
fn scripted_read_with_signals(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
    health: CounterHealth,
    kernel: KernelEvidence,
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
        health,
        kernel,
        reservation,
    )
    .expect("scripted read packs")
}

fn window_of(started: u64, finished: u64) -> Option<ReadWindow> {
    ReadWindow::new(Some(started), Some(finished))
}

/// One staged broad capture: a real pinned provider file, a
/// `Counters` plan over it, and banks staged through the genuine
/// publication algorithm. The directory holds the scene alive.
struct BroadScene {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    objects: PinnedObjects,
    object: PinnedObjectId,
    plan: AttachPlan,
    banks: CounterBanks,
    pool: SemanticResourcePool,
}

fn stage_single_provider(pool: SemanticResourcePool, slots: u32) -> BroadScene {
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"selected-detail broad provider bytes");
    let objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &path,
        None,
        1,
        "detail-digest",
    );
    let object = objects.pinned().next().unwrap().id;
    let mut plan = toggle_object_plan(object, slots);
    let banks = stage_toggle_banks(&pool, &objects, &mut plan);
    BroadScene {
        _dir: dir,
        path,
        objects,
        object,
        plan,
        banks,
        pool,
    }
}

/// Two provider files in one shared pin store (the M1 host shape:
/// broad and convert resolve in the same id space), each with the
/// same endpoint offsets, so file identity — never the offset
/// alone — carries the distinction. Ids are read back after the
/// merge, never assumed.
struct MultiScene {
    _dir: tempfile::TempDir,
    path_a: std::path::PathBuf,
    path_b: std::path::PathBuf,
    objects: PinnedObjects,
    id_a: PinnedObjectId,
    id_b: PinnedObjectId,
    plan: AttachPlan,
    banks: CounterBanks,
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
    let path_a = toggle_provider(&dir, "provider-a.so", b"provider A bytes for detail");
    let path_b = toggle_provider(&dir, "provider-b.so", b"provider B bytes for detail");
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
        path_a,
        path_b,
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
    pin: Arc<PidPin>,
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
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    promotion_scene_with_pin(
        pin,
        convert_plan,
        convert_pins,
        required_map,
        endpoint,
        cookie,
        exec_id,
    )
}

/// [`promotion_scene_with_required`] over a caller-held original:
/// two bundles sharing one pin isolate provider/coverage checks
/// from original-custody checks (identical original, same image).
#[allow(clippy::too_many_arguments)] // Test seam mirroring promotion_scene_with_required plus the shared pin.
fn promotion_scene_with_pin(
    pin: Arc<PidPin>,
    convert_plan: AttachPlan,
    convert_pins: PinnedObjects,
    required_map: BTreeMap<PinnedObjectId, BTreeSet<u32>>,
    endpoint: Option<u64>,
    cookie: u64,
    exec_id: u64,
) -> PromotionScene {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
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
        pin,
        bundle,
    }
}

/// The convert envelope for one provider object: that provider's
/// broad slots verbatim, reindexed dense (the child envelope IS
/// this subset).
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

/// The convert envelope for one provider object when the broad
/// plan holds more endpoints than a Detailed child admits: the
/// provider's LAST `take` broad slots, reindexed dense.
fn convert_tail(plan: &AttachPlan, object: PinnedObjectId, take: usize) -> AttachPlan {
    let mut slots: Vec<Slot> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == object)
        .cloned()
        .collect();
    let skip = slots.len().saturating_sub(take);
    slots.drain(..skip);
    for (index, slot) in slots.iter_mut().enumerate() {
        slot.index = index as u32;
    }
    AttachPlan::from_slots(slots)
}

/// Counting inner activation source: records every CAS attempt
/// in a shared counter (the service owns and drops the source, so
/// tests observe attempts through the handle). Production passes
/// the genuine minter; tests assert zero attempts on every
/// pre-CAS refusal path.
struct StubInner {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    refusal: Option<crate::inventory_promotion::lifecycle::NativeActivationRefusal>,
}

impl StubInner {
    fn succeeding(calls: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Self {
            calls,
            refusal: None,
        }
    }
}

impl crate::inventory_promotion::lifecycle::NativeActivationSource for StubInner {
    fn activate(
        &mut self,
        _session: &Session,
        expected: &SelectedActivationBinding,
    ) -> Result<
        crate::inventory_promotion::lifecycle::NativeCasReceipt,
        crate::inventory_promotion::lifecycle::NativeActivationRefusal,
    > {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.refusal {
            Some(refusal) => Err(refusal),
            None => Ok(
                crate::inventory_promotion::lifecycle::NativeCasReceipt::scripted(*expected),
            ),
        }
    }
}

fn broad_facts(generation: u64, stopped: bool) -> BroadToggleFacts {
    BroadToggleFacts {
        generation: NonZeroU64::new(generation).unwrap(),
        stopped,
    }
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

fn counts_for(plan: &AttachPlan, entered: u64, returned: u64) -> Vec<(u64, u64, u64)> {
    vec![(entered, returned, 0); plan.slots.len()]
}

#[test]
fn selected_detail_promotion_request_carries_endpoint_receipt() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::{
        PromotionRefusal, PromotionRequestError, SelectedEndpointReceipt, ViewRevision,
    };
    let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
    let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
    let view = scripted_promotion_view_with_baseline_for_test(
        pin.pid(),
        pin.start_time(),
        1,
        custody,
        0xC00,
        0xE9E,
    );
    // The receipt rides the request path structurally: queue with it,
    // take it back with it.
    let mut promoter = Promoter::new();
    assert!(promoter.enable(crate::inventory_promotion::CaptureId::new(11)));
    let receipt = SelectedEndpointReceipt::new(view.revision(), 0x80);
    assert_eq!(receipt.view(), view.revision());
    assert_eq!(receipt.file_offset(), 0x80);
    promoter
        .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), receipt)
        .expect("exact pair with receipt queues");
    let request = promoter.take_request().expect("mailbox holds it");
    assert_eq!(request.endpoint(), Some(receipt));
    // A receipt naming another view is stale, never rebound.
    let mut stale = Promoter::new();
    assert!(stale.enable(crate::inventory_promotion::CaptureId::new(11)));
    let foreign = SelectedEndpointReceipt::new(ViewRevision::new(999), 0x80);
    assert_eq!(
        stale
            .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), foreign)
            .unwrap_err(),
        PromotionRequestError::Refused(PromotionRefusal::StaleView)
    );
    // The legacy path carries no receipt; the adapter must refuse
    // such requests closed (covered at resolve), never default.
    let mut legacy = Promoter::new();
    assert!(legacy.enable(crate::inventory_promotion::CaptureId::new(11)));
    legacy
        .request(Arc::clone(&view), CallerId(3), ModuleId(5))
        .expect("exact legacy pair queues");
    let taken: PromotionRequest = legacy.take_request().expect("mailbox holds it");
    assert_eq!(taken.endpoint(), None);
}

#[test]
fn selected_detail_window_event_names_are_stable_words() {
    // Every lifecycle event renders a stable static word (the
    // ledger vocabulary); constructing each pins the set.
    for (event, name) in [
        (DetailWindowEvent::Reserved, "reserved"),
        (DetailWindowEvent::Bound, "bound"),
        (DetailWindowEvent::CasWon, "cas_won"),
        (DetailWindowEvent::CasRefused, "cas_refused"),
        (DetailWindowEvent::Closed, "closed"),
        (DetailWindowEvent::CloseRefused, "close_refused"),
        (
            DetailWindowEvent::CancelledUnactivated,
            "cancelled_unactivated",
        ),
    ] {
        assert_eq!(event.name(), name);
    }
}

#[test]
fn selected_detail_endpoint_unresolved_never_first_matches() {
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    // The positive control: provider A's 0x80 resolves to broad
    // row 0 — exactly one of the two same-offset rows.
    let proved = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let resolved = resolve_endpoint(
        &proved.request,
        proved.bundle.convert_subset(),
        &scene.plan,
        &scene.objects,
    )
    .expect("one file plus one offset resolves");
    assert_eq!(resolved.selected, 0);
    assert_eq!(
        resolved.physical,
        AttachKey {
            object: scene.id_a,
            file_offset: 0x80,
        }
    );
    // No receipt: the legacy request fails closed, never defaults
    // to a first row.
    let legacy = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
        None,
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &legacy.request,
            legacy.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Offset absent from the provider subset: no child slot.
    let absent = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
        Some(0xDEAD),
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &absent.request,
            absent.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Ambiguous provider subset: two required objects for one
    // request never pick a first.
    let ambiguous = promotion_scene_with_required(
        convert_a.clone(),
        scene.objects.clone(),
        BTreeMap::from([
            (scene.id_a, BTreeSet::from([0])),
            (scene.id_b, BTreeSet::from([0])),
        ]),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &ambiguous.request,
            ambiguous.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Empty provider subset: nothing required, nothing resolved.
    let empty = promotion_scene_with_required(
        convert_a.clone(),
        scene.objects.clone(),
        BTreeMap::new(),
        Some(0x80),
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &empty.request,
            empty.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Provider file absent from broad: the child names a file the
    // broad plan never published.
    let dir = tempfile::tempdir().unwrap();
    let path_c = toggle_provider(&dir, "provider-c.so", b"provider C bytes, unpublished");
    let pins_c =
        crate::discovery::identity::test_fixture::real_scan_pin(&path_c, None, 1, "digest-c");
    let id_c = pins_c.pinned().next().unwrap().id;
    let convert_c = AttachPlan::from_slots(vec![provider_slot(0, id_c, 0x80, "C_Sign")]);
    let missing = promotion_scene(convert_c, pins_c, id_c, Some(0x80), 0xC00, 0xE9E);
    assert_eq!(
        resolve_endpoint(
            &missing.request,
            missing.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Unpinned child object: without a content key the file match
    // is incomparable and fails closed.
    let unpinned = promotion_scene(
        convert_a.clone(),
        PinnedObjects::empty(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &unpinned.request,
            unpinned.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::EndpointUnresolved
    );
    // Forwarded entry: a child slot outside the required object
    // names ChildForeignSlot distinctly (the gate would refuse
    // Foreign; the adapter refuses before charging).
    let mut mixed_slots: Vec<Slot> = convert_a.slots.clone();
    mixed_slots.push(provider_slot(2, scene.id_b, 0xA0, "C_Forwarded"));
    let mixed = AttachPlan::from_slots(mixed_slots);
    let forwarded = promotion_scene(
        mixed,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    assert_eq!(
        resolve_endpoint(
            &forwarded.request,
            forwarded.bundle.convert_subset(),
            &scene.plan,
            &scene.objects,
        )
        .unwrap_err(),
        SelectedDetailRefusal::ChildForeignSlot
    );
}

#[test]
fn selected_detail_custody_is_take_once() {
    let pool = test_pool();
    let scene = stage_single_provider(pool, 513);
    let convert = convert_tail(&scene.plan, scene.object, 13);
    let proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 512 * 0x10),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    assert!(!custody.is_occupied());
    assert!(custody.take_reserved().is_none());
    assert!(custody.take_bound().is_none());
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("first reserve places its reservation");
    assert!(custody.is_occupied());
    assert!(custody.take_bound().is_none(), "reserved is not bound");
    let reservation = custody.take_reserved().expect("take-once yields it");
    assert_eq!(reservation.selected(), 512);
    // Take moves the value but NOT the admission: the live
    // reservation still occupies until its terminal disposition.
    assert!(
        custody.is_occupied(),
        "take moves the reservation; admission follows it"
    );
    assert!(custody.take_reserved().is_none(), "no second take");
    // A parked bound window takes through the bound path only.
    let window = reservation.bind_generation(DETAIL_GENERATION);
    custody
        .place_bound(BoundWindow::Active(window))
        .expect("vacant custody parks");
    assert!(custody.is_occupied());
    assert!(custody.take_reserved().is_none(), "bound is not reserved");
    let parked = custody.take_bound().expect("bound takes once");
    assert!(
        matches!(parked, BoundWindow::Active(_)),
        "the parked state survives the take"
    );
    assert!(
        custody.is_occupied(),
        "a taken window still occupies until its terminal"
    );
    assert!(custody.take_bound().is_none(), "no second bound take");
    // Dropping the taken window releases admission (fail-safe
    // against a permanent WindowActive); the ledger still needs
    // its explicit terminal, which the lifecycle twins prove.
    drop(parked);
    assert!(!custody.is_occupied());
}
