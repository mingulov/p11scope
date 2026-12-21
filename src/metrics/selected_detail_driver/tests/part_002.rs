
#[test]
fn selection_refusal_lines_name_endpoint_reason_and_remedy() {
    // Every refused selection reaches the operator as one plain
    // line: endpoint, named reason, aggregate-only continuation,
    // and the remedy for the shape. Single line each, always.
    let line = format_selection_refused_line("C_Sign", "endpoint_unknown", true);
    assert!(
        line.starts_with("p11scope: --select-endpoint C_Sign"),
        "names the flag and endpoint: {line}"
    );
    assert!(
        line.contains("endpoint_unknown"),
        "names the reason: {line}"
    );
    assert!(
        line.contains("aggregate-only"),
        "says the capture continues: {line}"
    );
    assert!(
        line.contains("--prearm-module"),
        "a run names its usual remedy: {line}"
    );
    assert_eq!(line.lines().count(), 1, "one line: {line}");

    let line = format_selection_refused_line("C_Sign", "endpoint_unknown", false);
    assert!(
        line.contains("--module"),
        "a profile names narrowing, not prearm: {line}"
    );
    assert!(
        !line.contains("--prearm-module"),
        "no run remedy on profile: {line}"
    );

    let line = format_selection_refused_line("C_Sign", "promotion_endpoint_ambiguous", true);
    assert!(
        line.contains("more than one"),
        "ambiguity says what matched: {line}"
    );
    assert!(line.contains("--module"), "ambiguity narrows: {line}");

    let line = format_selection_refused_line("C_Sign", "promotion_scope_unsupported", false);
    assert!(
        line.contains("--pid"),
        "scope names the one process: {line}"
    );

    let line = format_selection_refused_line("C_Sign", "broad_stopping", true);
    assert!(
        line.contains("broad_stopping") && line.contains("aggregate-only"),
        "open failures stay named and continuing: {line}"
    );

    let line = format_selection_withheld_line("C_Sign", "broad_stopping");
    assert!(
        line.starts_with("p11scope: --select-endpoint C_Sign"),
        "withheld names the endpoint: {line}"
    );
    assert!(
        line.contains("withheld") && line.contains("broad_stopping"),
        "withheld names the void: {line}"
    );
    assert!(
        line.contains("aggregate"),
        "withheld says counters continue: {line}"
    );
    assert_eq!(line.lines().count(), 1, "one line: {line}");
}

#[test]
fn promotion_driver_select_cancel_reselect_conserves_both_ledgers() {
    // Real counter → selection → cancel/reselect through the
    // driver: the first attempt reserves and its worker fails
    // (no delivery, no CAS); the reselect reserves again on the
    // capture-monotonic seq, then cancels before delivery (no
    // CAS, cancelled_unactivated row). Both ledgers conserve:
    // bracket seqs order, charges return to baseline, custody
    // drains, and the report carries no combined totals.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let convert = convert_for(&scene.plan, scene.object);
    let mut proved = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x90),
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
    let charged_baseline = scene.pool.snapshot().charged_bytes;
    let rows = scene.plan.slots.len();

    // Attempt 1: reserve, then the worker fails outright.
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 5),
        window_of(10, 20),
    );
    let accepted = driver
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
        .expect("proved request reserves");
    assert_eq!(accepted.seq, 1);
    assert!(
        accepted.deltas().is_none(),
        "a fresh window opens no interval"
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
        .expect("idle service starts");
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("failure settles")
    else {
        panic!("a failed worker never installs");
    };
    assert!(
        matches!(
            update.outcome,
            PromotionOutcome::Refused {
                reason: PromotionRefusal::PreparationFailed,
            }
        ),
        "failed preparation refuses by name: {:?}",
        update.outcome
    );
    proved.promoter.set_status(update);
    assert!(driver.is_idle(), "settled failure idles the service");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no delivery, no CAS"
    );

    // Reselect on the same driver: the fresh request reserves on
    // the continued seq, then cancels before delivery.
    let mut proved2 = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x90),
        0xC01,
        0xE9F,
    );
    let before2 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(30, 40),
    );
    let accepted2 = driver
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
        .expect("reselect reserves after the orphan drained");
    assert_eq!(accepted2.seq, 2, "bracket seqs continue across reselect");
    let (tx, rx) =
        std::sync::mpsc::channel::<crate::inventory_promotion::lifecycle::PreparationOutcome>();
    let (inner2, calls2) = stub_source();
    driver
        .start(
            proved2.request,
            &proved2.bundle,
            capacity(),
            inner2,
            move || rx.recv().expect("gated delivery"),
        )
        .expect("reselect starts");
    driver.cancel(PromotionEnd::Cancelled);
    tx.send(settled_failure())
        .expect("cancelled delivery lands");
    let DriverEvent::Status(update2) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("cancel settles")
    else {
        panic!("cancel before delivery never installs");
    };
    assert!(
        matches!(
            update2.outcome,
            PromotionOutcome::Ended {
                reason: PromotionEnd::Cancelled,
            }
        ),
        "cancel confirms by name: {:?}",
        update2.outcome
    );
    proved2.promoter.set_status(update2);
    assert_eq!(
        calls2.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cancel before delivery skips the CAS"
    );

    // Both ledgers conserve: window rows order, charges return,
    // and nothing sums the ledgers.
    let events = &driver.ledger().events;
    let names: Vec<&str> = events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec![
            "reserved",
            "promotion_outcome",
            "reserved",
            "cancelled_unactivated",
            "promotion_outcome",
        ],
        "window rows order across reselect: {names:?}"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_baseline,
        "abandoned reservations release every charge"
    );
    assert!(
        events.iter().all(|row| row.get("total").is_none()),
        "no combined totals anywhere: {events:?}"
    );
    // A third reserve still works: custody drained, nothing wedged.
    let proved3 = promotion_scene(
        convert_for(&scene.plan, scene.object),
        scene.objects.clone(),
        scene.object,
        Some(0x90),
        0xC02,
        0xEA0,
    );
    let before3 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 11),
        window_of(50, 60),
    );
    let accepted3 = driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved3.request,
            &proved3.bundle,
            Ok(before3),
            rows,
            0,
            &scene.pool,
        )
        .expect("custody drains across attempts");
    assert_eq!(accepted3.seq, 3);
}

#[test]
fn promotion_driver_held_return_brackets_window_without_transfer() {
    // A call that enters before the window and returns inside it
    // is bracketed, never transferred: the entry stays in its own
    // interval, the return lands in the window delta, and
    // unrelated slots keep their full counts on their own terms.
    // The window stages through the real adapter body (bind
    // downstream of a genuine reservation); the close, ledger and
    // composer under test are the driver's.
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
    // Slot 1 holds one entered-but-unreturned call at the before
    // mark; every other slot is quiet.
    let mut held = counts_for(&scene.plan, 0, 0);
    held[1] = (1, 0, 0);
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &held,
        window_of(10, 20),
    );
    let accepted = reserve_detail_window_on_banks_collecting(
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
    .expect("held call reserves");
    assert_eq!(accepted.seq, 1);
    let reservation = custody.take_reserved().expect("reservation parks");
    let window = reservation.bind_generation(9);
    let mut driver = PromotionDriver::new();
    driver.stage_open_window_for_test(window, brackets, seq, proved.request);
    // The held call returns inside the window while unrelated
    // slots run three full calls each.
    let mut after = counts_for(&scene.plan, 3, 3);
    after[1] = (1, 1, 0);
    let after_read = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &after,
        window_of(30, 40),
    );
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts,
    };
    let report = driver
        .close(&broad, &scene.plan, CounterMode::Counts, Ok(after_read))
        .expect("ordered close delivers lineage");
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    assert_eq!(report.lineage.broad_original_index, 1);
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), driver.ledger());
    let section = &composed["evidence"]["selected_detail"];
    let aggregate = &section["aggregate"];
    assert_eq!(aggregate["rows"][1]["entered"], serde_json::json!(0));
    assert_eq!(aggregate["rows"][1]["returned"], serde_json::json!(1));
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(3));
    assert_eq!(aggregate["rows"][0]["returned"], serde_json::json!(3));
    assert!(aggregate.get("total").is_none());
    // The staged detail span renders beside it through the real
    // detail renderer: the collector observes two genuine reads
    // over the convert envelope and the interval — same endpoint,
    // separate units — is never summed with the aggregate.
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
    detail_counts[1] = (0, 1, 0);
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
    let detail_rows = &composed["evidence"]["selected_detail"]["detail"];
    assert_eq!(detail_rows["rows"][1]["returned"], serde_json::json!(1));
    assert!(detail_rows.get("total").is_none());
}

#[test]
fn promotion_driver_install_confirm_reports_active_for_the_exact_pair() {
    // O9 install-confirm leg: after a genuine reservation, the
    // Installing arrival is posed (the worker + poll + CAS + mint
    // chain that yields DriverEvent::Install is unrunnable
    // unprivileged — see seed_installing_for_test); the
    // confirmation under test is genuine: note_installed emits
    // Active for exactly the held request's pair, records the
    // "active" row, and idles the service. The window-open half —
    // poll's Install arm taking custody bound — needs a genuine
    // Ready and stays with the host composition: the reservation
    // parks untouched here.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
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
    let mut driver = PromotionDriver::new();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: BroadToggleFacts {
            generation: broad_generation(),
            stopped: false,
        },
    };
    let rows = scene.plan.slots.len();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 5),
        window_of(10, 20),
    );
    let accepted = driver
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
        .expect("proved request reserves");
    assert_eq!(accepted.seq, 1);
    let (caller, provider) = (proved.request.caller().0, proved.request.provider().0);
    let request_id = proved.request.id();
    driver.seed_installing_for_test(proved.request);
    let update = driver
        .note_installed()
        .expect("outstanding install confirms");
    assert_eq!(update.request, request_id);
    assert!(
        matches!(
            update.outcome,
            PromotionOutcome::Active { pair }
                if pair.caller() == caller && pair.provider() == provider
        ),
        "Active names exactly the held pair: {:?}",
        update.outcome
    );
    assert!(driver.is_idle(), "confirm releases the service");
    assert!(
        driver.note_installed().is_none(),
        "confirm fires once: no outstanding install remains"
    );
    let events = &driver.ledger().events;
    let names: Vec<&str> = events
        .iter()
        .map(|row| row["event"].as_str().unwrap_or("<?>"))
        .collect();
    assert_eq!(
        names,
        vec!["reserved", "promotion_outcome"],
        "confirm records beside the reservation: {names:?}"
    );
    let outcome = events
        .iter()
        .find(|row| row["event"] == "promotion_outcome")
        .expect("the active row records");
    assert_eq!(outcome["outcome"], serde_json::json!("active"));
    assert_eq!(outcome["caller"], serde_json::json!(caller));
    assert_eq!(outcome["provider"], serde_json::json!(provider));
    assert!(
        outcome.get("total").is_none(),
        "no combined totals: {outcome:?}"
    );
    // The window-open half stays parked: only poll's Install arm
    // (genuine Ready, host composition) takes custody bound.
    assert_eq!(driver.reserved_for, Some(request_id));
    assert!(driver.open_window.is_none());
}

#[test]
fn promotion_driver_shared_target_second_request_stays_aggregate_only() {
    // One open window per broad: while provider A holds the
    // window, provider B's identical-offset endpoint refuses
    // `WindowActive` and keeps serving exact aggregate counts
    // (nothing held, nothing diverted). After the first window
    // winds down, the second endpoint reserves cleanly.
    use crate::attach::counter_banks::BroadToggleFacts;
    use crate::inventory_promotion::PromotionOutcome;
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut proved_a = promotion_scene(
        convert_for(&scene.plan, scene.id_a),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let proved_b = promotion_scene(
        convert_for(&scene.plan, scene.id_b),
        scene.objects.clone(),
        scene.id_b,
        Some(0x80),
        0xC01,
        0xE9F,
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
    let before_a = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 4, 4),
        window_of(10, 20),
    );
    driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_a.request,
            &proved_a.bundle,
            Ok(before_a),
            rows,
            0,
            &scene.pool,
        )
        .expect("first endpoint reserves");
    let before_b = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 6, 6),
        window_of(20, 30),
    );
    let refused = driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b.request,
            &proved_b.bundle,
            Ok(before_b),
            rows,
            0,
            &scene.pool,
        )
        .unwrap_err();
    assert_eq!(
        refused.refusal,
        SelectedDetailRefusal::WindowActive,
        "the shared gate refuses the second window"
    );
    assert!(
        refused.bracket.is_none(),
        "a pre-acceptance refusal mints no receipt"
    );
    // B's aggregate is intact and exact: a fresh collector over
    // two genuine reads shows every count on its own terms.
    let mut aggregate = CounterCollector::new(limits_for(&scene.plan), scene.pool.reserver());
    let base = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 6, 6),
        window_of(20, 30),
    );
    assert!(matches!(
        aggregate.observe(Ok(base)),
        CounterObservation::Initial
    ));
    let live = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(30, 40),
    );
    let CounterObservation::Advanced { deltas, .. } = aggregate.observe(Ok(live)) else {
        panic!("aggregate advances beside the open window");
    };
    assert_eq!((deltas[2].entered, deltas[2].returned), (3, 3));
    // The first window winds down (cancel → settle → abandon);
    // then the second endpoint reserves on the continued seq.
    let (inner, _) = stub_source();
    driver
        .start(
            proved_a.request,
            &proved_a.bundle,
            capacity(),
            inner,
            settled_failure,
        )
        .expect("first attempt starts");
    driver.cancel(PromotionEnd::Cancelled);
    let DriverEvent::Status(update) =
        driver_poll_until(&mut driver, Duration::from_secs(30)).expect("cancel settles")
    else {
        panic!("cancel before delivery never installs");
    };
    assert!(matches!(
        update.outcome,
        PromotionOutcome::Ended {
            reason: PromotionEnd::Cancelled,
        }
    ));
    proved_a.promoter.set_status(update);
    let before_b2 = scripted_read(
        &scene.pool,
        &scene.plan,
        broad_generation(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 12, 12),
        window_of(40, 50),
    );
    let accepted_b = driver
        .reserve(
            &broad,
            &scene.plan,
            &scene.objects,
            &proved_b.request,
            &proved_b.bundle,
            Ok(before_b2),
            rows,
            0,
            &scene.pool,
        )
        .expect("admission releases after wind-down");
    assert_eq!(accepted_b.seq, 2);
}
