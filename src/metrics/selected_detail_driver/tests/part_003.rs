
#[test]
fn promotion_driver_capacity_and_gate_refusals_lose_nothing() {
    // The refusal matrix through the driver: every refusal names
    // itself in the ledger, releases its charges, mints nothing
    // it cannot honor, and leaves a clean reselect. Pre-start
    // gates refuse before any worker spawns (no wasted
    // preparation); post-acceptance gate refusals carry their
    // bracket for aggregate rendering.
    use crate::attach::counter_banks::{BroadToggleFacts, DetailToggleRefusal};
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();
    let mut driver = PromotionDriver::new();

    // (a) Start without reserve: the worker fails, nothing was
    // ever held, and the ledger shows only the outcome.
    let proved = promotion_scene(
        convert_for(&scene.plan, scene.id_a),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let (inner, calls) = stub_source();
    driver
        .start(
            proved.request,
            &proved.bundle,
            capacity(),
            inner,
            settled_failure,
        )
        .expect("vacant custody still runs the worker path");
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("failure settles")
    else {
        panic!("a failed worker never installs");
    };
    assert!(matches!(
        update.outcome,
        PromotionOutcome::Refused {
            reason: PromotionRefusal::PreparationFailed,
        }
    ));
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no delivery, no CAS"
    );
    let names: Vec<&str> = driver
        .ledger()
        .events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec!["promotion_outcome"],
        "no reservation, no window rows: {names:?}"
    );

    // (b) A two-provider bundle refuses at the pre-start gate
    // before any worker spawns.
    let two_provider = promotion_scene_with_required(
        convert_for(&scene.plan, scene.id_a),
        scene.objects.clone(),
        BTreeMap::from([
            (scene.id_a, BTreeSet::from([0])),
            (scene.id_b, BTreeSet::from([0])),
        ]),
        Some(0x80),
        0xC01,
        0xE9F,
    );
    let spawned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawned_worker = Arc::clone(&spawned);
    let (inner_b, _) = stub_source();
    let refused = driver
        .start(
            two_provider.request,
            &two_provider.bundle,
            capacity(),
            inner_b,
            move || {
                spawned_worker.store(true, std::sync::atomic::Ordering::SeqCst);
                settled_failure()
            },
        )
        .unwrap_err();
    assert_eq!(refused, PromotionRefusal::EndpointAmbiguous);
    assert!(
        !spawned.load(std::sync::atomic::Ordering::SeqCst),
        "gated starts spawn no worker"
    );
    assert!(driver.is_idle());

    // (c) The same shape refuses at reserve (pre-acceptance: no
    // receipt, no seq), then a proved request reserves cleanly.
    let two_provider_c = promotion_scene_with_required(
        convert_for(&scene.plan, scene.id_a),
        scene.objects.clone(),
        BTreeMap::from([
            (scene.id_a, BTreeSet::from([0])),
            (scene.id_b, BTreeSet::from([0])),
        ]),
        Some(0x80),
        0xC01,
        0xE9F,
    );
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
            &two_provider_c.request,
            &two_provider_c.bundle,
            Ok(before),
            rows,
            0,
            &scene.pool,
        )
        .unwrap_err();
    assert_eq!(refused.refusal, SelectedDetailRefusal::EndpointUnresolved);
    assert!(refused.bracket.is_none());
    let proved2 = promotion_scene(
        convert_for(&scene.plan, scene.id_a),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC02,
        0xEA0,
    );
    let before2 = scripted_read(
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
            &proved2.request,
            &proved2.bundle,
            Ok(before2),
            rows,
            0,
            &scene.pool,
        )
        .expect("clean reselect after refusals");
    assert_eq!(accepted.seq, 1, "refusals minted no seq");

    // (d) Quarantined banks refuse post-acceptance: the bracket
    // carries its interval, the charge is refunded.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    scene.banks.poison_directory_for_test();
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let proved = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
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
        SelectedDetailRefusal::Gate(DetailToggleRefusal::Quarantined)
    );
    let bracket = refused
        .bracket
        .as_ref()
        .expect("post-acceptance refusal carries its bracket");
    assert_eq!(bracket.seq, 1);
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged,
        "refused reserves refund every charge"
    );

    // (e) A stopping broad refuses the same way.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut driver = PromotionDriver::new();
    let stopping = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: true,
        },
    };
    let proved = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC00,
        0xE9E,
    );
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
            &stopping,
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
        SelectedDetailRefusal::Gate(DetailToggleRefusal::BroadStopping)
    );
    assert!(refused.bracket.is_some());
    // (`NotPublished`/`Foreign`/`Changed`/`Budget` ride the same
    // driver passthrough; the adapter twins pin each gate word.)
}

#[test]
fn promotion_driver_stop_races_disclose_once_and_never_install() {
    // Stop during preparation: the worker runs to its genuine
    // end, its outcome is disposed (never CASed), and the stop
    // confirms exactly once with the orphan abandoned.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let convert = convert_for(&scene.plan, scene.object);
    let mut proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();

    // (a) Stop lands while the worker is still preparing.
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 5),
        window_of(10, 20),
    );
    driver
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
        .expect("stop race reserves");
    let (tx, rx) =
        std::sync::mpsc::channel::<crate::inventory_promotion::lifecycle::PreparationOutcome>();
    let (inner, calls) = stub_source();
    driver
        .start(
            proved.request,
            &proved.bundle,
            capacity(),
            inner,
            move || rx.recv().expect("gated delivery"),
        )
        .expect("stop race starts");
    driver.cancel(PromotionEnd::RunStopped);
    tx.send(settled_failure()).expect("stopped delivery lands");
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("stop settles")
    else {
        panic!("a stopped worker never installs");
    };
    assert!(
        matches!(
            update.outcome,
            PromotionOutcome::Ended {
                reason: PromotionEnd::RunStopped,
            }
        ),
        "stop confirms by name: {:?}",
        update.outcome
    );
    assert!(proved.promoter.set_status(update).is_some());
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "stop before delivery skips the CAS"
    );
    let mut sink = std::io::sink();
    assert!(
        driver.poll(&mut sink).is_none(),
        "the stop discloses exactly once"
    );
    let names: Vec<&str> = driver
        .ledger()
        .events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec!["reserved", "cancelled_unactivated", "promotion_outcome"],
        "stop rows order: {names:?}"
    );
}

#[test]
fn promotion_driver_refused_binding_transfers_parked_window_to_close() {
    // An activation refusal parks its bound window in custody
    // BEFORE the terminal status: the status transfers the
    // parked window to the pending-close context (never strands
    // it), and the close records the terminal result — one
    // outcome row, one close row, released charges and admission,
    // and a reselect that succeeds.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();
    let proved_b1 = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC01,
        0xE9F,
    );
    let charged_b1 = scene.pool.snapshot().charged_bytes;
    let before_b1 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 7, 7),
        window_of(50, 60),
    );
    driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b1.request,
            &proved_b1.bundle,
            Ok(before_b1),
            rows,
            0,
            &scene.pool,
        )
        .expect("refusal scene reserves");
    // The CAS seam's park, through the driver's own custody: take
    // the reservation once, bind its sealed generation, park
    // Unactivated — exactly the state a binding refusal leaves.
    let reservation = driver.custody.take_reserved().expect("reservation parks");
    driver
        .custody
        .place_bound(BoundWindow::Unactivated(reservation.bind_generation(9)))
        .expect("vacant slot parks the bound window");
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let pending = scripted_pending_for(&proved_b1, expected_binding(domain, 9, 0xC01, 0xE9F));
    let request_b1 = proved_b1.request.id();
    // `start` would have recorded the flight's request; the
    // worker half stays posed, so the request poses with it.
    driver.stage_current_for_test(proved_b1.request.clone());
    driver.seed_installing_for_test(proved_b1.request);
    driver
        .reclaim(pending, None)
        .expect("activation failure reclaims for genuine disposal");
    assert!(
        !driver.pending_close(),
        "nothing awaits its close before the terminal status"
    );
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("reclaim settles")
    else {
        panic!("a reclaimed handoff never installs");
    };
    assert!(
        matches!(
            update.outcome,
            PromotionOutcome::Refused {
                reason: PromotionRefusal::ActivationFailed,
            }
        ),
        "activation failure refuses by name: {:?}",
        update.outcome
    );
    assert_eq!(update.request, request_b1);
    assert!(driver.is_idle(), "settled refusal idles the service");
    assert!(
        driver.pending_close(),
        "the terminal status transfers the parked window to its close"
    );
    let after_b1 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 10, 10),
        window_of(60, 70),
    );
    let report = driver
        .close(&broad, &scene.plan, CounterMode::Counts, Ok(after_b1))
        .expect("transferred window closes");
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    // The close report is caller-owned: its after-receipt lease
    // releases with it, before the charge accounting below.
    drop(report);
    assert!(
        !driver.pending_close(),
        "the close consumes the pending context"
    );
    let names: Vec<&str> = driver
        .ledger()
        .events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec!["reserved", "promotion_outcome", "closed"],
        "refusal rows order: {names:?}"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_b1,
        "the terminal close releases every charge"
    );
    assert!(
        !driver.custody.is_occupied(),
        "the terminal close releases admission"
    );
    // A reselect reserves: nothing stranded, nothing wedged.
    let proved_b1_next = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC02,
        0xEA0,
    );
    let before_next = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 11),
        window_of(70, 80),
    );
    driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b1_next.request,
            &proved_b1_next.bundle,
            Ok(before_next),
            rows,
            0,
            &scene.pool,
        )
        .expect("reselect reserves after the terminal close");
}

#[test]
fn promotion_driver_reclaimed_open_window_closes_after_terminal_status() {
    // A host-refused install with the open window already in
    // place BEFORE disposal settles (as the Install arm leaves
    // it): the terminal status keeps the window's context, and
    // the close records it directly — no post-status restore.
    // Reclaim with nothing outstanding still fails closed,
    // returning the handoff.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();
    let proved_b2 = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC03,
        0xEA1,
    );
    let charged_b2 = scene.pool.snapshot().charged_bytes;
    let before_b2 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 7, 7),
        window_of(50, 60),
    );
    driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b2.request,
            &proved_b2.bundle,
            Ok(before_b2),
            rows,
            0,
            &scene.pool,
        )
        .expect("reclaim scene reserves");
    // Open through the driver's own custody, as the CAS seam and
    // Install arm do: take once, bind, hold open with the
    // reserve's own brackets, seq and request.
    let reservation = driver.custody.take_reserved().expect("reservation parks");
    let window = reservation.bind_generation(9);
    let brackets = driver.brackets.take().expect("reserve staged brackets");
    let seq = driver.seq;
    let request_b2 = proved_b2.request.id();
    driver.stage_open_window_for_test(window, brackets, seq, proved_b2.request.clone());
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
    let binding = expected_binding(domain, 9, 0xC03, 0xEA1);
    let probe = scripted_pending_for(&proved_b2, binding);
    driver
        .reclaim(probe, Some(PromotionEnd::Cancelled))
        .expect_err("nothing outstanding, nothing reclaims");
    let pending = scripted_pending_for(&proved_b2, binding);
    driver.seed_installing_for_test(proved_b2.request);
    driver
        .reclaim(pending, Some(PromotionEnd::Cancelled))
        .expect("posed handoff reclaims");
    assert!(
        driver.pending_close(),
        "the open window awaits its close across disposal"
    );
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("reclaim settles")
    else {
        panic!("a reclaimed handoff never installs");
    };
    assert!(
        matches!(
            update.outcome,
            PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled,
            }
        ),
        "reclaim confirms by name: {:?}",
        update.outcome
    );
    assert_eq!(update.request, request_b2);
    assert!(driver.is_idle(), "settled reclaim idles the service");
    assert!(
        driver.pending_close(),
        "the terminal status keeps the open context"
    );
    let after_b2 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 10, 10),
        window_of(60, 70),
    );
    let report = driver
        .close(&broad, &scene.plan, CounterMode::Counts, Ok(after_b2))
        .expect("open window closes after its terminal status");
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    // The close report is caller-owned: its after-receipt lease
    // releases with it, before the charge accounting below.
    drop(report);
    assert!(
        !driver.pending_close(),
        "the close consumes the pending context"
    );
    let names: Vec<&str> = driver
        .ledger()
        .events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec!["reserved", "promotion_outcome", "closed"],
        "reclaim rows order: {names:?}"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_b2,
        "the terminal close releases every charge"
    );
    assert!(
        !driver.custody.is_occupied(),
        "the terminal close releases admission"
    );
    // A reselect reserves: nothing stranded, nothing wedged.
    let proved_b2_next = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x80),
        0xC04,
        0xEA2,
    );
    let before_next = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 11),
        window_of(70, 80),
    );
    driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b2_next.request,
            &proved_b2_next.bundle,
            Ok(before_next),
            rows,
            0,
            &scene.pool,
        )
        .expect("reselect reserves after the terminal close");
}

#[test]
fn promotion_driver_unrelated_endpoint_stays_aggregate_only() {
    // Negative twin: selecting provider A's endpoint leaves
    // provider B aggregate-only. B's slots appear in the window's
    // aggregate rows with exact counts, but B is named nowhere
    // else — no lineage, no events, no detail — and B's own
    // intervals serve full counts beside the window.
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
    driver
        .close(&broad, &plan, CounterMode::Counts, Ok(after))
        .expect("ordered close delivers");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), driver.ledger());
    let section = &composed["evidence"]["selected_detail"];
    assert_eq!(
        section["lineage"]["broad_original_index"],
        serde_json::json!(0)
    );
    assert_eq!(
        section["aggregate"]["rows"][2]["entered"],
        serde_json::json!(9),
        "B's window counts stay in the aggregate rows"
    );
    assert_eq!(
        section["aggregate"]["rows"][2]["returned"],
        serde_json::json!(9)
    );
    let text = serde_json::to_string(section).expect("section serializes");
    assert!(
        !text.contains("\"selected\":2") && !text.contains("\"selected\":3"),
        "B is never the selection: {text}"
    );
    assert!(
        !text.contains("C_Other"),
        "B's names appear nowhere in the window record: {text}"
    );
    assert!(
        section.get("detail").is_none(),
        "no detail records without detail deltas"
    );
    // B's own intervals serve full counts beside the window.
    let mut aggregate = CounterCollector::new(limits_for(&plan), scene.pool.reserver());
    let base = scripted_read(
        &scene.pool,
        &plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&plan, 4, 4),
        window_of(20, 30),
    );
    assert!(matches!(
        aggregate.observe(Ok(base)),
        CounterObservation::Initial
    ));
    let mut live_counts = counts_for(&plan, 7, 7);
    live_counts[2] = (13, 13, 0);
    let live = scripted_read(
        &scene.pool,
        &plan,
        broad_generation(),
        CounterMode::Counts,
        &live_counts,
        window_of(30, 40),
    );
    let CounterObservation::Advanced { deltas, .. } = aggregate.observe(Ok(live)) else {
        panic!("aggregate advances beside the window");
    };
    assert_eq!((deltas[2].entered, deltas[2].returned), (9, 9));
    assert_eq!((deltas[0].entered, deltas[0].returned), (3, 3));
}
