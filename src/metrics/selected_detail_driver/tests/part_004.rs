
#[test]
fn promotion_driver_selected_detail_isolates_unrelated_endpoint_by_identity() {
    // Isolation twin with positive detail: provider A's endpoint
    // carries genuine detail rows while provider B stays exact
    // aggregate. B's slots appear in the aggregate rows with exact
    // counts, and B is absent from the detail rows by structured
    // endpoint identity (slot/object/file_offset) — the detail
    // section is present and exact for A, so the absence proves
    // isolation rather than globally disabled detail.
    use super::super::selected_detail::reserve_detail_window_on_banks_collecting;
    use crate::attach::counter_banks::BroadToggleFacts;
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut plan = scene.plan.clone();
    plan.slots[2].names = vec!["C_Other".into()];
    plan.slots[3].names = vec!["C_OtherVerify".into()];
    let proved = promotion_scene(
        convert_for(&plan, scene.id_a),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let facts = BroadToggleFacts {
        generation: broad_generation(),
        stopped: false,
    };
    let custody = DetailWindowCustody::new();
    let mut brackets = BroadBracketCollector::new(4, 0, scene.pool.reserver());
    let mut seq = 0u64;
    let before = scripted_read(
        &scene.pool,
        &plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&plan, 1, 1),
        window_of(10, 20),
    );
    reserve_detail_window_on_banks_collecting(
        &scene.banks,
        facts,
        &plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(before),
        &scene.pool.reserver(),
        &custody,
    )
    .expect("provider A reserves");
    let reservation = custody.take_reserved().expect("reservation parks");
    let mut driver = PromotionDriver::new();
    driver.stage_open_window_for_test(
        reservation.bind_generation(9),
        brackets,
        seq,
        proved.request,
    );
    let mut during = counts_for(&plan, 4, 4);
    during[2] = (10, 10, 0);
    during[3] = (10, 10, 0);
    let after = scripted_read(
        &scene.pool,
        &plan,
        broad_generation(),
        CounterMode::Counts,
        &during,
        window_of(20, 30),
    );
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts,
    };
    let report = driver
        .close(&broad, &plan, CounterMode::Counts, Ok(after))
        .expect("ordered close delivers");
    drop(report);
    // Positive detail for A alone: the collector observes two
    // genuine reads over A's convert envelope and the interval
    // records through the real detail renderer.
    let convert_plan = proved.bundle.convert_subset().plan().clone();
    let mut detail_collector =
        CounterCollector::new(limits_for(&convert_plan), scene.pool.reserver());
    let detail_first = scripted_read(
        &scene.pool,
        &convert_plan,
        NonZeroU64::new(9).unwrap(),
        CounterMode::Counts,
        &counts_for(&convert_plan, 0, 0),
        window_of(10, 20),
    );
    assert!(matches!(
        detail_collector.observe(Ok(detail_first)),
        CounterObservation::Initial
    ));
    let mut detail_counts = counts_for(&convert_plan, 0, 0);
    detail_counts[0] = (5, 4, 0);
    detail_counts[1] = (7, 7, 0);
    let detail_second = scripted_read(
        &scene.pool,
        &convert_plan,
        NonZeroU64::new(9).unwrap(),
        CounterMode::Counts,
        &detail_counts,
        window_of(20, 30),
    );
    let CounterObservation::Advanced { deltas, .. } =
        detail_collector.observe(Ok(detail_second))
    else {
        panic!("the detail interval advances");
    };
    driver.record_detail(&deltas, CounterMode::Counts, 9);
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), driver.ledger());
    let section = &composed["evidence"]["selected_detail"];
    // B stays exact aggregate beside the window.
    assert_eq!(
        section["aggregate"]["rows"][2]["entered"],
        serde_json::json!(9),
        "B's window counts stay in the aggregate rows"
    );
    assert_eq!(
        section["aggregate"]["rows"][2]["returned"],
        serde_json::json!(9)
    );
    // The detail section is present and exact for A.
    let detail = section.get("detail").expect("A records detail");
    assert_eq!(detail["scope"], serde_json::json!("detail"));
    assert_eq!(detail["detail_generation"], serde_json::json!(9));
    let rows = detail["rows"].as_array().expect("detail rows render");
    assert_eq!(rows.len(), 2, "detail covers A's two slots: {rows:?}");
    assert_eq!(rows[0]["entered"], serde_json::json!(5));
    assert_eq!(rows[0]["returned"], serde_json::json!(4));
    assert_eq!(rows[1]["entered"], serde_json::json!(7));
    assert_eq!(rows[1]["returned"], serde_json::json!(7));
    // Every detail row names A's endpoint identity, and no row
    // names B's: A and B share file offsets, so the pinned
    // object id carries the distinction.
    for (row, offset) in rows.iter().zip([0x80u64, 0x90u64]) {
        assert_eq!(
            row["object"],
            serde_json::json!(scene.id_a.0),
            "detail row names A's object: {row:?}"
        );
        assert_eq!(row["file_offset"], serde_json::json!(offset));
        assert_ne!(
            row["object"],
            serde_json::json!(scene.id_b.0),
            "no detail row names B's object: {row:?}"
        );
    }
    let text = serde_json::to_string(detail).expect("detail serializes");
    assert!(
        !text.contains("C_Other"),
        "B's names appear nowhere in the detail record: {text}"
    );
}

#[test]
fn promotion_driver_child_envelope_refuses_past_detailed_ceiling() {
    // Negative twin: no de facto Detailed capacity expansion. A
    // convert envelope past the Detailed slot ceiling refuses at
    // the gate before any window opens; charges refund, custody
    // stays vacant, and a small envelope reserves right after on
    // the same banks.
    use crate::attach::counter_banks::{BroadToggleFacts, DetailToggleRefusal};
    // Sized from the configured Detailed ceiling, so the negative
    // overhangs by exactly one slot under both the default (512)
    // and wide-detailed-2112 builds. The WIDE-scale staging
    // envelope needs headroom past the small-scene pool (an
    // accounting limit only; staged bytes stay far below it).
    let overhang = p11scope_ebpf_common::MAX_SLOTS;
    let overhang_offset = 0x80 + u64::from(overhang) * 0x10;
    let pool = SemanticResourcePool::reference_limit(128 * 1024 * 1024);
    let scene = stage_single_provider(pool, overhang + 1);
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();
    let ceiling = p11scope_ebpf_common::MAX_SLOTS as usize;
    assert_eq!(rows, ceiling + 1, "the scene overhangs the ceiling");
    let full_map: BTreeSet<u32> = (0..rows as u32).collect();
    let proved = promotion_scene_with_required(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        BTreeMap::from([(scene.object, full_map)]),
        Some(overhang_offset),
        0xC00,
        0xE9E,
    );
    let charged = scene.pool.snapshot().charged_bytes;
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 2, 2),
        window_of(10, 20),
    );
    let refused = driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved.request,
            &proved.bundle,
            Ok(before),
            rows,
            0,
            &scene.pool,
        )
        .unwrap_err();
    assert_eq!(
        refused.refusal,
        SelectedDetailRefusal::Gate(DetailToggleRefusal::ChildShape)
    );
    assert!(
        refused.bracket.is_some(),
        "post-acceptance refusal carries its bracket"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged,
        "the refused envelope refunds every charge"
    );
    // A small envelope over the same banks reserves cleanly: no
    // capacity grew, nothing wedged.
    let mut small_slots: Vec<Slot> = scene
        .plan
        .slots
        .iter()
        .filter(|slot| slot.index == overhang)
        .cloned()
        .collect();
    small_slots[0].index = 0;
    let small_convert = AttachPlan::from_slots(small_slots);
    let proved_small = promotion_scene_with_required(
        small_convert,
        scene.objects.clone(),
        BTreeMap::from([(scene.object, BTreeSet::from([0]))]),
        Some(overhang_offset),
        0xC01,
        0xE9F,
    );
    let before_small = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 3),
        window_of(20, 30),
    );
    let accepted = driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_small.request,
            &proved_small.bundle,
            Ok(before_small),
            rows,
            0,
            &scene.pool,
        )
        .expect("small envelope reserves after the refusal");
    assert_eq!(accepted.seq, 2);
}

#[test]
fn promotion_driver_close_composes_lineage_and_aggregate_bracket() {
    // The close path through the driver: the staged window closes
    // exactly once (a second close fails benignly with no window),
    // and the composer publishes lineage plus the aggregate
    // bracket with exact counts. The whole section carries no
    // combined totals anywhere, recursively.
    use super::super::selected_detail::reserve_detail_window_on_banks_collecting;
    use crate::attach::counter_banks::BroadToggleFacts;
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let convert = convert_for(&scene.plan, scene.object);
    let proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x90),
        0xC00,
        0xE9E,
    );
    let facts = BroadToggleFacts {
        generation: broad_generation(),
        stopped: false,
    };
    let custody = DetailWindowCustody::new();
    let mut brackets = BroadBracketCollector::new(4, 0, scene.pool.reserver());
    let mut seq = 0u64;
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 5),
        window_of(10, 20),
    );
    reserve_detail_window_on_banks_collecting(
        &scene.banks,
        facts,
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(before),
        &scene.pool.reserver(),
        &custody,
    )
    .expect("close scene reserves");
    let reservation = custody.take_reserved().expect("reservation parks");
    let mut driver = PromotionDriver::new();
    driver.stage_open_window_for_test(
        reservation.bind_generation(9),
        brackets,
        seq,
        proved.request,
    );
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts,
    };
    let report = driver
        .close(&broad, &scene.plan, CounterMode::Counts, Ok(after))
        .expect("ordered close delivers lineage");
    assert_eq!(report.drift, None);
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    assert_eq!(
        driver
            .close(
                &broad,
                &scene.plan,
                CounterMode::Counts,
                Ok(scripted_read(
                    &scene.pool,
                    &scene.plan,
                    broad_generation(),
                    CounterMode::Counts,
                    &counts_for(&scene.plan, 8, 9),
                    window_of(40, 50),
                ))
            )
            .unwrap_err(),
        DriverCloseError::NoOpenWindow,
        "a second close fails benignly"
    );
    let names: Vec<&str> = driver
        .ledger()
        .events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(names, vec!["closed"], "close records once: {names:?}");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), driver.ledger());
    let section = &composed["evidence"]["selected_detail"];
    let lineage = &section["lineage"];
    assert_eq!(lineage["broad_original_index"], serde_json::json!(1));
    assert_eq!(lineage["endpoint_offset"], serde_json::json!(0x90));
    assert_eq!(lineage["broad_generation"], serde_json::json!(7));
    assert_eq!(lineage["broad_read_seq_before"], serde_json::json!(1));
    assert_eq!(lineage["broad_read_seq_after"], serde_json::json!(2));
    assert_eq!(lineage["detail_generation"], serde_json::json!(9));
    let aggregate = &section["aggregate"];
    assert_eq!(aggregate["rows"][1]["entered"], serde_json::json!(3));
    assert_eq!(aggregate["rows"][1]["returned"], serde_json::json!(4));
    assert_eq!(aggregate["mode"], serde_json::json!("counts"));
    assert_eq!(aggregate["seq_before"], serde_json::json!(1));
    assert_eq!(aggregate["seq_after"], serde_json::json!(2));
    assert!(section.get("selection").is_none());
    assert!(section.get("detail").is_none());
    fn assert_no_totals(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                assert!(
                    !map.contains_key("total"),
                    "no combined totals anywhere: {value:?}"
                );
                for nested in map.values() {
                    assert_no_totals(nested);
                }
            }
            serde_json::Value::Array(items) => {
                for nested in items {
                    assert_no_totals(nested);
                }
            }
            _ => {}
        }
    }
    assert_no_totals(section);
}

/// Headless mailbox (P1a): a receipt naming another revision is
/// stale — the selection raced a redraw — and refuses without
/// queueing, never rebound to the viewed frame. The control stays
/// idle and a receipt naming the viewed revision still queues.
#[test]
fn headless_request_stale_view_refuses() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    let view = scripted_promotion_view_for_test();
    assert_eq!(view.revision(), ViewRevision::new(3));
    let stale = SelectedEndpointReceipt::new(ViewRevision::new(4), 0x80);
    assert_eq!(
        promoter.request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), stale),
        Err(PromotionRequestError::Refused(PromotionRefusal::StaleView)),
        "a receipt for another view is stale, never rebound"
    );
    assert!(
        promoter.take_request().is_none(),
        "a stale request queues nothing"
    );
    assert_eq!(promoter.state(), PromotionState::Idle, "control stays idle");
    assert!(promoter.enabled(), "the run stays bound");
    // The mailbox is unpoisoned: the viewed revision still queues.
    let fresh = SelectedEndpointReceipt::new(view.revision(), 0x80);
    let id = promoter
        .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), fresh)
        .expect("viewed revision queues after a stale refusal");
    let taken = promoter.take_request().expect("mailbox holds it");
    assert_eq!(taken.id(), id);
    assert_eq!(taken.endpoint(), Some(fresh));
}

/// Headless mailbox (P1a): a pair outside the fixed viewed frame
/// refuses `PairNotInView` — never queued, never replaced by
/// another row — on either axis. The control stays idle and the
/// exact pair still queues.
#[test]
fn headless_request_pair_not_in_view() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    let view = scripted_promotion_view_for_test();
    let receipt = SelectedEndpointReceipt::new(view.revision(), 0x80);
    for (caller, provider) in [(CallerId(3), ModuleId(6)), (CallerId(4), ModuleId(5))] {
        assert_eq!(
            promoter.request_with_endpoint(Arc::clone(&view), caller, provider, receipt),
            Err(PromotionRequestError::PairNotInView),
            "off-view pair refuses: {caller:?}/{provider:?}"
        );
    }
    assert!(
        promoter.take_request().is_none(),
        "off-view requests queue nothing"
    );
    assert_eq!(promoter.state(), PromotionState::Idle, "control stays idle");
    // The mailbox is unpoisoned: the exact pair still queues.
    let id = promoter
        .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), receipt)
        .expect("exact pair queues after off-view refusals");
    let taken = promoter.take_request().expect("mailbox holds it");
    assert_eq!(taken.id(), id);
    assert_eq!(taken.endpoint(), Some(receipt));
}

/// Headless mailbox (P1a): a view naming another capture refuses
/// `ForeignCapture` even when the receipt names the viewed
/// revision, so the stale check cannot be what refuses it. The
/// inputs refuse the same way under either check order, so this
/// twin does not pin the order.
#[test]
fn headless_request_foreign_capture() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    let base = scripted_promotion_view_for_test();
    let foreign = Arc::new(PromotionView::new(
        CaptureId::new(12),
        base.revision(),
        Arc::clone(base.presentation()),
    ));
    let receipt = SelectedEndpointReceipt::new(foreign.revision(), 0x80);
    assert_eq!(
        receipt.view(),
        foreign.revision(),
        "the stale check passes by construction"
    );
    assert_eq!(
        promoter.request_with_endpoint(Arc::clone(&foreign), CallerId(3), ModuleId(5), receipt),
        Err(PromotionRequestError::ForeignCapture),
        "a view from another capture never queues"
    );
    assert!(
        promoter.take_request().is_none(),
        "a foreign view queues nothing"
    );
    assert_eq!(promoter.state(), PromotionState::Idle, "control stays idle");
    assert_eq!(promoter.capture(), Some(CaptureId::new(11)));
    // The mailbox is unpoisoned: the bound capture still queues.
    let fresh = SelectedEndpointReceipt::new(base.revision(), 0x80);
    promoter
        .request_with_endpoint(Arc::clone(&base), CallerId(3), ModuleId(5), fresh)
        .expect("bound capture queues after a foreign refusal");
    let taken = promoter.take_request().expect("mailbox holds it");
    assert_eq!(taken.endpoint(), Some(fresh));
}

/// Headless mailbox (P1a): the one-slot mailbox refuses a repeat
/// of the in-flight pair as `Duplicate` and a distinct pair as
/// `Busy`, holding the first ticket throughout; cancel drains the
/// untaken request and the next request queues with a fresh serial.
#[test]
fn headless_mailbox_busy_duplicate() {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(11)));
    let base = scripted_promotion_view_for_test();
    let mut presentation = (**base.presentation()).clone();
    let second = crate::inventory_present::EdgeView {
        caller: CallerId(7),
        module: ModuleId(9),
        ..base.presentation().edges[0].clone()
    };
    presentation.edges.push(second);
    let view = Arc::new(PromotionView::new(
        CaptureId::new(11),
        base.revision(),
        Arc::new(presentation),
    ));
    let first = SelectedEndpointReceipt::new(view.revision(), 0x80);
    let id1 = promoter
        .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), first)
        .expect("first request queues");
    assert_eq!(promoter.state(), PromotionState::Queued);
    assert_eq!(
        promoter.snapshot(None).request,
        Some(id1),
        "mailbox holds the first ticket"
    );
    assert_eq!(
        promoter.request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), first),
        Err(PromotionRequestError::Refused(PromotionRefusal::Duplicate)),
        "a repeat of the in-flight pair is a duplicate"
    );
    let other = SelectedEndpointReceipt::new(view.revision(), 0x90);
    assert_eq!(
        promoter.request_with_endpoint(Arc::clone(&view), CallerId(7), ModuleId(9), other),
        Err(PromotionRequestError::Refused(PromotionRefusal::Busy)),
        "a distinct pair while outstanding is busy"
    );
    assert_eq!(
        promoter.snapshot(None).request,
        Some(id1),
        "refusals queue nothing over the first ticket"
    );
    assert_eq!(promoter.cancel(), PromotionCancel::Cancelled);
    assert_eq!(
        promoter.state(),
        PromotionState::Ended(PromotionEnd::Cancelled),
        "cancel ends the untaken request"
    );
    assert!(
        promoter.take_request().is_none(),
        "cancel drains the mailbox"
    );
    let id2 = promoter
        .request_with_endpoint(Arc::clone(&view), CallerId(3), ModuleId(5), first)
        .expect("requeue succeeds after cancel");
    assert_ne!(id2, id1, "the requeue takes a fresh serial");
    let taken = promoter.take_request().expect("mailbox holds the requeue");
    assert_eq!(taken.id(), id2);
    assert_eq!(taken.endpoint(), Some(first));
    assert_eq!(
        (taken.caller(), taken.provider()),
        (CallerId(3), ModuleId(5))
    );
}

/// Headless mailbox (P1a): a legacy `None`-endpoint request taken
/// from a headless (display-less) promoter reaches the adapter and
/// refuses `EndpointUnresolved` on the `verify_reserve_inputs`
/// path — closed, with no window parked and no charge taken. The
/// baseline genuinely agrees with the request, so the refusal is
/// the missing receipt, not a mismatch; a receipt-carrying request
/// then verifies clean on the same custody.
#[test]
fn headless_legacy_none_endpoint_refused_closed() {
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let convert = convert_for(&scene.plan, scene.object);
    let legacy = promotion_scene(
        convert.clone(),
        scene.objects.clone(),
        scene.object,
        None,
        0xC00,
        0xE9E,
    );
    assert_eq!(legacy.request.endpoint(), None);
    assert!(
        legacy.bundle.baseline.matches_request(&legacy.request),
        "the baseline agrees: the refusal is the missing receipt"
    );
    let custody = DetailWindowCustody::new();
    let before = scene.pool.snapshot().charged_bytes;
    assert_eq!(
        verify_reserve_inputs(
            &legacy.request,
            &legacy.bundle,
            &scene.plan,
            &scene.objects,
            &custody,
        ),
        Err(SelectedDetailRefusal::EndpointUnresolved),
        "a legacy request refuses closed at the adapter"
    );
    assert!(!custody.is_occupied(), "no window parks on refusal");
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        before,
        "no charge is taken on refusal"
    );
    // The custody is unpoisoned: a receipt-carrying request over a
    // fresh bundle verifies clean on the same custody.
    let proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x90),
        0xC00,
        0xE9E,
    );
    let resolved = verify_reserve_inputs(
        &proved.request,
        &proved.bundle,
        &scene.plan,
        &scene.objects,
        &custody,
    )
    .expect("receipt request verifies after a legacy refusal");
    assert_eq!(resolved.selected, 1);
    assert_eq!(resolved.physical.file_offset, 0x90);
}

// --- K0 (broad-cells detail) twins ---
//
// The K0 window opens over a resolved selection with the
// selection-time broad read as its baseline, and closes with the
// close read: the detail is the selected slot's own broad cells
// over the window. Twins drive the same open/close bodies
// production runs, with scripted reads through the genuine fold
// and witness facts through the genuine tap.

use crate::attach::PidLifecycleTap;
use p11scope_ebpf_common::{
    DISCOVERY_EXEC_TASK_REPLACED, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT,
    DiscoveryRecord,
};

/// One K0 selection through the production stage: resolve
/// genuinely against the live plan and record the attempt.
fn k0_exec_record(pid: u32, ts: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = ts;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = DISCOVERY_KIND_EXEC;
    record.case_id = DISCOVERY_EXEC_TASK_REPLACED;
    record
}

fn k0_exit_record(pid: u32, ts: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = ts;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record
}

/// Witness facts through the genuine tap: open a read, apply the
/// scripted records, snapshot. A failed read-open fails loudly so
/// an exotic clock never silently rewords a twin.
fn k0_facts_after(pid: u32, apply: impl FnOnce(&PidLifecycleTap)) -> LifecycleFacts {
    let tap = PidLifecycleTap::test_for(pid, crate::events::DiscoveryDomain::test_standin(7));
    assert!(
        tap.begin_read(Some(100)).is_some(),
        "the K0 twin read opens"
    );
    apply(&tap);
    tap.test_facts().expect("the K0 twin tap stays readable")
}

/// The saturated twins must script return values consistent
/// with `returned` (the `rv {0: returned}` production shape):
/// with no return values the torn-read guard would fire on
/// their window and mask a broken saturation latch.
fn assert_k0_read_rv_consistent(read: &CounterRead) {
    for row in read.view().rows.expect("scripted rows") {
        let view = row.view();
        let sum: u64 = view.rv_counts.values().sum();
        assert_eq!(
            sum, view.returned,
            "saturated twin scripts consistent return values"
        );
    }
}

/// A scripted read with explicit producer health and consistent
/// return values (`rv {0: returned}` on every row), through the
/// genuine fold and pack (mirrors `scripted_read_consistent`,
/// which is always healthy).
fn k0_scripted_read(
    pool: &SemanticResourcePool,
    plan: &AttachPlan,
    generation: NonZeroU64,
    mode: CounterMode,
    counts: &[(u64, u64, u64)],
    window: Option<ReadWindow>,
    health: CounterHealth,
) -> CounterRead {
    assert_eq!(
        counts.len(),
        plan.slots.len(),
        "one explicit sample per plan slot"
    );
    let limits = CounterLimits {
        rows: plan.slots.len(),
        rv_keys: plan.slots.len(),
    };
    let mut rows = Vec::with_capacity(plan.slots.len());
    let held: Vec<CountStats> = counts
        .iter()
        .map(|&(entered, returned, errors)| CountStats {
            entered,
            returned,
            errors,
        })
        .collect();
    for (slot, index) in plan.slots.iter().zip(0..) {
        let cells = vec![CounterCell::Counts(&held[index])];
        let slot_rvs = [(
            RvKey {
                slot: slot.index,
                _pad: 0,
                rv: 0,
            },
            counts[index].1,
        )];
        rows.push(
            CounterRow::fold(slot, mode, cells, slot_rvs, limits, 0)
                .expect("explicit cells fold"),
        );
    }
    let reservation = ReadReservation::reserve(rows.len(), rows.len(), &pool.reserver())
        .expect("read reserves");
    CounterRead::new(
        generation,
        mode,
        window,
        Ok(rows),
        health,
        KernelEvidence::default(),
        reservation,
    )
    .expect("scripted read packs")
}

#[test]
fn k0_detail_equals_broad_slot_delta_over_window() {
    // Healthy K0 (counts): the detail is the selected slot's own
    // broad cells between the selection-time read and the close
    // read — (15, 12, 1) here — while other slots carry their own
    // (10, 10, 0). No refusal records on success.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    assert_eq!(resolved.slot, 2);
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(100, 100, 0), (100, 100, 0), (100, 100, 0), (100, 100, 0)],
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_consistent(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(110, 110, 0), (110, 110, 0), (115, 112, 1), (110, 110, 0)],
        window_of(20, 30),
    );
    close_k0_window(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &mut ledger,
    );
    let record = ledger.selection.as_ref().expect("selection records");
    assert_eq!(record.refusal, None, "success records no refusal");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    let detail = section.get("detail").expect("detail renders");
    assert_eq!(detail["scope"], serde_json::json!("detail"));
    assert_eq!(detail["mode"], serde_json::json!("counts"));
    assert_eq!(
        detail["detail_generation"],
        serde_json::json!(BROAD_GENERATION),
        "K0 detail names the broad banks it comes from"
    );
    let rows = detail["rows"].as_array().expect("detail rows");
    assert_eq!(rows.len(), 1, "detail carries only the selected slot");
    assert_eq!(rows[0]["slot"], serde_json::json!(2));
    assert_eq!(rows[0]["entered"], serde_json::json!(15));
    assert_eq!(rows[0]["returned"], serde_json::json!(12));
    assert_eq!(rows[0]["errors"], serde_json::json!(1));
    assert!(
        rows[0].get("total_ns").is_none(),
        "counts rows carry no time"
    );
    let aggregate = section.get("aggregate").expect("aggregate renders");
    assert_eq!(aggregate["seq_before"], serde_json::json!(1));
    assert_eq!(aggregate["seq_after"], serde_json::json!(2));
    let aggregate_rows = aggregate["rows"].as_array().expect("aggregate rows");
    assert_eq!(aggregate_rows.len(), 4, "aggregate stays scope-wide");
    assert_eq!(aggregate_rows[2]["entered"], serde_json::json!(15));
    assert_eq!(aggregate_rows[0]["entered"], serde_json::json!(10));
    assert!(section.get("lineage").is_none(), "K0 joins no lineage");
}
