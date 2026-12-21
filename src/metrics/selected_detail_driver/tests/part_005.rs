
#[test]
fn k0_detail_carries_per_mode_cells() {
    // One mode per measurement: counts rows carry no time keys,
    // timestamps rows add totals, latency rows add buckets. Values
    // are the selected slot's window deltas in every mode.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0001", &mut ledger)
            .expect("live name resolves for the K0 window");
        let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
        let before = scripted_read_consistent(
            &scene.pool,
            &scene.plan,
            generation,
            mode,
            &counts_for(&scene.plan, 100, 100),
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
            mode,
            &counts_for(&scene.plan, 110, 110),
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
        assert_eq!(
            ledger
                .selection
                .as_ref()
                .expect("selection records")
                .refusal,
            None,
            "success records no refusal in {mode:?}"
        );
        let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
        let detail = composed["evidence"]["selected_detail"]
            .get("detail")
            .expect("detail renders");
        assert_eq!(detail["mode"], serde_json::json!(mode.name()));
        let rows = detail["rows"].as_array().expect("detail rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["slot"], serde_json::json!(1));
        assert_eq!(rows[0]["entered"], serde_json::json!(10));
        assert_eq!(rows[0]["returned"], serde_json::json!(10));
        match mode {
            CounterMode::Counts => {
                assert!(rows[0].get("total_ns").is_none(), "counts: no time");
                assert!(rows[0].get("max_ns").is_none(), "counts: no time");
                assert!(rows[0].get("buckets").is_none(), "counts: no buckets");
            }
            CounterMode::Timestamps => {
                assert_eq!(rows[0]["total_ns"], serde_json::json!(100));
                assert_eq!(rows[0]["max_ns"], serde_json::json!(10));
                assert!(rows[0].get("buckets").is_none(), "timestamps: no buckets");
            }
            CounterMode::Latency => {
                assert_eq!(rows[0]["total_ns"], serde_json::json!(100));
                assert_eq!(rows[0]["max_ns"], serde_json::json!(10));
                assert_eq!(
                    rows[0]["buckets"].as_array().expect("buckets").len(),
                    32,
                    "latency carries its buckets"
                );
            }
        }
    }
}

#[test]
fn k0_exec_in_window_voids_detail() {
    // An exec of the selected caller between the bounds voids the
    // detail with the caller-changed word: the window's calls can
    // no longer be attributed to the selected caller. A witness
    // fault fails closed the same way. Nothing renders on a void.
    for (label, after_facts) in [
        (
            "exec",
            Ok(Some(k0_facts_after(7, |tap| {
                tap.observe_record(&k0_exec_record(7, 200));
            }))),
        ),
        (
            "fault",
            Ok(Some(k0_facts_after(7, |tap| {
                tap.observe_malformed();
            }))),
        ),
        ("unreadable", Err(PidContinuityRefusal::Terminal)),
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
        let before = scripted_read(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 100, 100),
            window_of(10, 20),
        );
        let window = open_k0_window(
            resolved,
            limits_for(&scene.plan),
            scene.pool.reserver(),
            Ok(before),
            k0_clean(),
            &mut ledger,
        )
        .expect("a healthy selection-time read opens the window");
        let after = scripted_read(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 110, 110),
            window_of(20, 30),
        );
        close_k0_window(
            window,
            &scene.plan,
            Ok(after),
            after_facts,
            true,
            &mut ledger,
        );
        let record = ledger.selection.as_ref().expect("selection records");
        assert_eq!(
            record.refusal,
            Some("promotion_caller_changed"),
            "{label} voids the detail"
        );
        let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
        let section = &composed["evidence"]["selected_detail"];
        assert!(section.get("detail").is_none(), "{label}: no detail");
        assert!(
            section.get("aggregate").is_none(),
            "{label}: no window aggregate"
        );
        assert!(section.get("lineage").is_none(), "{label}: no lineage");
        assert_eq!(
            section["events"],
            serde_json::json!([]),
            "{label}: no events"
        );
    }
}

#[test]
fn k0_break_without_exec_renders_clean_end() {
    // K0-4: a pure break (leader exit with no exec record) ends the
    // window cleanly and renders, because the counter bank's probes
    // are bound to the original task — a later PID reuse cannot add
    // counts. (Was promotion_caller_retired before the task-binding
    // ruling.)
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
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
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let break_only = k0_facts_after(7, |tap| {
        tap.observe_record(&k0_exit_record(7, 200));
    });
    assert!(
        break_only.latest_exec.is_none(),
        "the twin stages a break with no exec"
    );
    assert!(
        break_only.greatest_break_ns.is_some(),
        "the twin stages a break"
    );
    close_k0_window(
        window,
        &scene.plan,
        Ok(after),
        Ok(Some(break_only)),
        true,
        &mut ledger,
    );
    let record = ledger.selection.as_ref().expect("selection records");
    assert_eq!(record.refusal, None, "a break ends cleanly");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_some());
}

#[test]
fn k0_unresolvable_or_ambiguous_selection_refuses() {
    // Preservation: an unknown or ambiguous endpoint refuses at
    // the stage exactly as today, and opens no window.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    assert!(
        k0_stage(&scene, "C_Missing", &mut ledger).is_none(),
        "unknown names open nothing"
    );
    assert_eq!(
        ledger.selection.as_ref().expect("refusal records").refusal,
        Some("endpoint_unknown")
    );
    let pool = test_pool();
    let multi = stage_two_providers(pool);
    let scope = Scope::Pid(std::process::id());
    let mut ledger = SelectionLedger::new();
    assert!(
        run_metrics_selection_stage("C_Sign", &multi.plan, &scope, None, &mut ledger).is_none(),
        "ambiguous names open nothing"
    );
    assert_eq!(
        ledger.selection.as_ref().expect("refusal records").refusal,
        Some("promotion_endpoint_ambiguous")
    );
}

#[test]
fn k0_cgroup_and_system_scopes_refuse_without_detail() {
    // Preservation: scopes without one original keep today's
    // named refusal and open no window.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    assert!(
        run_metrics_selection_stage(
            "C_Toggle0001",
            &scene.plan,
            &Scope::System,
            None,
            &mut ledger
        )
        .is_none(),
        "system scope opens nothing"
    );
    assert_eq!(
        ledger.selection.as_ref().expect("refusal records").refusal,
        Some("promotion_scope_unsupported")
    );
    let dir = tempfile::tempdir().unwrap();
    let held =
        std::sync::Arc::new(std::fs::File::open(dir.path()).expect("cgroup stand-in opens"));
    let mut ledger = SelectionLedger::new();
    assert!(
        run_metrics_selection_stage(
            "C_Toggle0001",
            &scene.plan,
            &Scope::Cgroup {
                id: 7,
                path: dir.path().to_path_buf(),
                dir: held,
            },
            None,
            &mut ledger,
        )
        .is_none(),
        "cgroup scope opens nothing"
    );
    assert_eq!(
        ledger.selection.as_ref().expect("refusal records").refusal,
        Some("promotion_scope_unsupported")
    );
}

#[test]
fn k0_zero_call_window_renders_explicit_zeros() {
    // Nothing happens in the window: the detail still renders,
    // with explicit zero rows and the reported window — measured
    // zeros over a proven window, never absence.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0003", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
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
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        None,
        "an idle window is still a success"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    let detail = section.get("detail").expect("detail renders");
    let rows = detail["rows"].as_array().expect("detail rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["entered"], serde_json::json!(0));
    assert_eq!(rows[0]["returned"], serde_json::json!(0));
    assert_eq!(rows[0]["errors"], serde_json::json!(0));
    let aggregate = section.get("aggregate").expect("the window still reports");
    assert_eq!(aggregate["seq_before"], serde_json::json!(1));
    assert_eq!(aggregate["seq_after"], serde_json::json!(2));
}

#[test]
fn k0_composer_renders_empty_envelope_for_empty_ledger() {
    // The composer with an empty ledger renders an empty envelope:
    // a present `selected_detail` with empty events, no selection
    // and no window products. Production never calls it this way
    // (flag absent → composer never called); the no-flag property
    // lives at the CLI seam, not here.
    let ledger = SelectionLedger::new();
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("selection").is_none(), "no selection staged");
    assert_eq!(section["events"], serde_json::json!([]));
    assert!(section.get("lineage").is_none());
    assert!(section.get("aggregate").is_none());
    assert!(section.get("detail").is_none());
}

#[test]
fn k0_detail_matches_aggregate_cells_parity() {
    // Output parity: the detail row equals the aggregate
    // bracket's row for the selected slot over the same window —
    // the same cells, the same mode fields, never a combined
    // total — under the envelope's closed keys.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0000", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Timestamps,
        &[(50, 40, 1), (100, 100, 0), (100, 100, 0), (100, 100, 0)],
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
        CounterMode::Timestamps,
        &[(70, 55, 3), (110, 110, 0), (110, 110, 0), (110, 110, 0)],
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
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    let detail = section.get("detail").expect("detail renders");
    let aggregate = section.get("aggregate").expect("aggregate renders");
    let detail_rows = detail["rows"].as_array().expect("detail rows");
    let aggregate_rows = aggregate["rows"].as_array().expect("aggregate rows");
    assert_eq!(detail_rows.len(), 1);
    let selected = aggregate_rows
        .iter()
        .find(|row| row["slot"] == serde_json::json!(0))
        .expect("aggregate carries the selected slot");
    assert_eq!(
        detail_rows[0], *selected,
        "detail cells equal the aggregate cells for the slot"
    );
    for fragment in [detail, aggregate] {
        assert!(fragment.get("total").is_none(), "no combined total renders");
    }
    let section_map = section.as_object().expect("envelope is an object");
    assert!(
        section_map.keys().all(|key| {
            ["selection", "events", "lineage", "aggregate", "detail"].contains(&key.as_str())
        }),
        "the envelope keeps its closed keys: {section_map:?}"
    );
}

#[test]
fn k0_retired_slot_voids_detail() {
    // The close plan no longer publishes the selected slot: the
    // detail voids as not-published. The after read runs over the
    // retired plan, so observing before checking would latch a
    // topology issue instead — the word pins the order.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let mut retired = scene.plan.clone();
    retired.slots.retain(|slot| slot.index != 2);
    let retired_counts: Vec<(u64, u64, u64)> =
        retired.slots.iter().map(|_| (110, 110, 0)).collect();
    let after = scripted_read(
        &scene.pool,
        &retired,
        generation,
        CounterMode::Counts,
        &retired_counts,
        window_of(20, 30),
    );
    close_k0_window(window, &retired, Ok(after), k0_clean(), true, &mut ledger);
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("not_published")
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}

#[test]
fn k0_failed_close_read_maps_stage() {
    // A failed close read voids with the read's mapped word —
    // quarantine, pool pressure and a missing binding name
    // themselves, every other stage maps to the topology
    // catch-all — and renders nothing.
    for (label, stage, word) in [
        ("quarantined", ReadStage::BankQuarantined, "quarantined"),
        ("routing", ReadStage::BankRouting, "broad_plan_topology"),
        ("budget", ReadStage::Budget, "budget"),
        (
            "absent",
            ReadStage::Shape(ReaderShapeCause::BindingAbsent),
            "broad_not_counter",
        ),
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
        let before = scripted_read(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 100, 100),
            window_of(10, 20),
        );
        let window = open_k0_window(
            resolved,
            limits_for(&scene.plan),
            scene.pool.reserver(),
            Ok(before),
            k0_clean(),
            &mut ledger,
        )
        .expect("a healthy selection-time read opens the window");
        close_k0_window(
            window,
            &scene.plan,
            Err(stage),
            k0_clean(),
            true,
            &mut ledger,
        );
        assert_eq!(
            ledger
                .selection
                .as_ref()
                .expect("selection records")
                .refusal,
            Some(word),
            "{label} maps to {word}"
        );
        let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
        let section = &composed["evidence"]["selected_detail"];
        assert!(section.get("detail").is_none(), "{label}: no detail");
        assert!(section.get("aggregate").is_none(), "{label}: no aggregate");
    }
}

#[test]
fn k0_capture_loss_latches_unknown() {
    // Capture loss or overflow in the window — a saturated
    // producer at either bound, or regressed counters at close —
    // latches the collector, and the detail voids as unknown
    // rather than reporting partial numbers.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    // Saturated selection-time read: no window opens.
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let saturated_before = k0_scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth {
            saturated: true,
            contended: false,
        },
    );
    assert_k0_read_rv_consistent(&saturated_before);
    assert!(
        open_k0_window(
            resolved,
            limits_consistent(&scene.plan),
            scene.pool.reserver(),
            Ok(saturated_before),
            k0_clean(),
            &mut ledger,
        )
        .is_none(),
        "a saturated selection-time read opens nothing"
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_plan_topology")
    );
    // Saturated close read: the opened window voids.
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let before = scripted_read_consistent(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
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
    let saturated_after = k0_scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
        CounterHealth {
            saturated: true,
            contended: false,
        },
    );
    assert_k0_read_rv_consistent(&saturated_after);
    close_k0_window(
        window,
        &scene.plan,
        Ok(saturated_after),
        k0_clean(),
        true,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_plan_topology"),
        "a saturated close read voids the window"
    );
    // Regressed close read: counters ran backwards, so no honest
    // interval exists.
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let regressed = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 50, 50),
        window_of(20, 30),
    );
    close_k0_window(
        window,
        &scene.plan,
        Ok(regressed),
        k0_clean(),
        true,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_plan_topology"),
        "a regressed close read voids the window"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}

#[test]
fn k0_unclean_close_boundary_voids() {
    // No proven quiescence (or a blind post-quiescence tail): the
    // witness may have missed an exec, so the window voids as
    // broad-stopping and discards the close read before observing.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    close_k0_window(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        false,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_stopping")
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}

#[test]
fn k0_failed_selection_read_refuses_at_open() {
    // A failed selection-time read refuses immediately with the
    // read's mapped word and opens no window.
    for (label, stage, word) in [
        ("quarantined", ReadStage::BankQuarantined, "quarantined"),
        ("routing", ReadStage::BankRouting, "broad_plan_topology"),
        (
            "absent",
            ReadStage::Shape(ReaderShapeCause::BindingAbsent),
            "broad_not_counter",
        ),
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        assert!(
            open_k0_window(
                resolved,
                limits_for(&scene.plan),
                scene.pool.reserver(),
                Err(stage),
                k0_clean(),
                &mut ledger,
            )
            .is_none(),
            "{label} opens no window"
        );
        assert_eq!(
            ledger
                .selection
                .as_ref()
                .expect("selection records")
                .refusal,
            Some(word),
            "{label} maps to {word}"
        );
    }
}

#[test]
fn k0_unreadable_open_witness_refuses() {
    // No provable witness at selection time — a failed tap, or a
    // session with no PID witness at all — refuses at open: no
    // provable window can open on this broad.
    for (label, facts) in [
        ("failed", Err(PidContinuityRefusal::Terminal)),
        ("absent", Ok(None)),
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
        let before = scripted_read(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 100, 100),
            window_of(10, 20),
        );
        assert!(
            open_k0_window(
                resolved,
                limits_for(&scene.plan),
                scene.pool.reserver(),
                Ok(before),
                facts,
                &mut ledger,
            )
            .is_none(),
            "{label} witness opens no window"
        );
        assert_eq!(
            ledger
                .selection
                .as_ref()
                .expect("selection records")
                .refusal,
            Some("broad_plan_topology"),
            "{label} witness refuses at open"
        );
    }
}
