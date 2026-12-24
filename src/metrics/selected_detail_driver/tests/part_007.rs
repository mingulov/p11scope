
#[test]
fn k0_discovery_losses_unchanged_renders() {
    // Preservation: nonzero but unchanged losses render — the void
    // is growth inside the window, never an absolute count.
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
    let window = open_k0_window_with_losses(
        resolved,
        limits_consistent(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        [1, 4],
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
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        [1, 4],
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        None,
        "unchanged losses render"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_some());
}

/// Capture facts carrying only a truncation total and its
/// exit-only subset, for the comparable-loss twins.
fn k0_facts(truncated: u64, exit_ended: u64) -> crate::render::CaptureFacts {
    crate::render::CaptureFacts {
        discovery_truncated: truncated,
        exit_ended_truncations: exit_ended,
        ..Default::default()
    }
}

#[test]
fn k0_comparable_losses_subtracts_exit_ended_truncations() {
    // The K0 window compares the live total minus the exit-only
    // loader-scan truncations, which prove their process exited
    // and are not discovery loss. Failures of the getter hooks (state
    // and read) are left out, and the subtraction saturates.
    let facts = crate::render::CaptureFacts {
        discovery_ring_loss: 5,
        discovery_state_failures: 6,
        discovery_read_failures: 7,
        discovery_truncated: 3,
        exit_ended_truncations: 2,
        ..Default::default()
    };
    assert_eq!(k0_comparable_losses(&facts), [5, 1]);
    let facts = crate::render::CaptureFacts {
        discovery_ring_loss: 5,
        discovery_state_failures: 6,
        discovery_read_failures: 7,
        discovery_truncated: 3,
        exit_ended_truncations: 9,
        ..Default::default()
    };
    assert_eq!(k0_comparable_losses(&facts), [5, 0]);
}

#[test]
fn k0_exit_only_truncation_growth_renders() {
    // Contract step 1 voids on real truncation growth only: the
    // window's totals grew by an exit-ended loader-scan
    // truncation (a short `run` child that exited before its
    // provider load was processed), so the comparable losses are
    // unchanged and the detail renders.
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
    let before_facts = k0_facts(1, 1);
    let window = open_k0_window_with_losses(
        resolved,
        limits_consistent(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        k0_comparable_losses(&before_facts),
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
    let after_facts = k0_facts(2, 2);
    assert!(
        after_facts.discovery_losses()[3] > before_facts.discovery_losses()[3],
        "the raw totals grew: the condition that used to void"
    );
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        k0_comparable_losses(&after_facts),
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        None,
        "exit-only growth renders"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_some());
}

#[test]
fn k0_mixed_truncation_growth_voids_as_broad_stopping() {
    // The totals grew by an exit-ended truncation and a real one:
    // the comparable losses grew, so the window still voids as
    // `broad_stopping`.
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
    let before_facts = k0_facts(1, 1);
    let window = open_k0_window_with_losses(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        k0_comparable_losses(&before_facts),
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
    let after_facts = k0_facts(3, 2);
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        k0_comparable_losses(&after_facts),
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_stopping"),
        "mixed growth voids"
    );
}

#[test]
fn k0_torn_return_value_window_refuses_as_broad_plan_topology() {
    // The run-12 shape: the selection read paired pre-call stats
    // with post-call return-value counts, so the windowed row is
    // entered/returned 0 with `rv_counts {"0": 4}`. Every counted
    // return adds exactly one return-value count, so the torn row
    // refuses as a topology mismatch instead of rendering rows
    // that disagree with themselves and the main report.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let limits = limits_with_rvs(&scene.plan, 4);
    let before = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        &vec![vec![(0, 100)]; scene.plan.slots.len()],
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits,
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        &vec![vec![(0, 104)]; scene.plan.slots.len()],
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
        Some("broad_plan_topology"),
        "the torn window refuses"
    );
    assert_eq!(ledger.k0_window_line(), "k0-window: opened=100/100 torn=1");
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none(), "no detail on a refusal");
    assert!(
        section.get("aggregate").is_none(),
        "no aggregate on a refusal"
    );
}

#[test]
fn k0_torn_unselected_row_refuses_as_broad_plan_topology() {
    // The guard checks every windowed row before the slot
    // filter: a tear confined to a non-selected row still
    // refuses, because the aggregate is built scope-wide from
    // the same deltas. Only slot 0 tears here (entered/returned
    // 0 with `rv_counts {"0": 4}`); the selected slot 2 stays
    // consistent.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    assert_eq!(resolved.slot, 2);
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let limits = limits_with_rvs(&scene.plan, 4);
    let before = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        &vec![vec![(0, 100)]; scene.plan.slots.len()],
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits,
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(100, 100, 0), (110, 110, 0), (110, 110, 0), (110, 110, 0)],
        &[
            vec![(0, 104)],
            vec![(0, 110)],
            vec![(0, 110)],
            vec![(0, 110)],
        ],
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
        Some("broad_plan_topology"),
        "a tear outside the selected slot still refuses"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none(), "no detail on a refusal");
    assert!(
        section.get("aggregate").is_none(),
        "no aggregate on a refusal"
    );
}

#[test]
fn k0_closing_read_is_taken_again_only_when_torn() {
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let read = |values: u64| {
        scripted_read_with_rvs(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 100, 100),
            &vec![vec![(0, values)]; scene.plan.slots.len()],
            window_of(10, 20),
        )
    };
    // The values each take reports per row, beside 100 returns.
    for (script, takes, kept) in [
        (&[100, 104][..], 1, 100),
        (&[104, 100][..], 2, 100),
        (&[96, 104][..], 2, 104),
    ] {
        let mut taken = 0;
        let out = k0_read_again_when_torn(|| {
            taken += 1;
            Ok(read(script[taken - 1]))
        })
        .expect("a scripted read");
        let rows = out.view().rows.expect("scripted rows");
        let values: u64 = rows[0].view().rv_counts.values().sum();
        assert_eq!((taken, values), (takes, kept), "{script:?}");
    }
}

#[test]
fn k0_consistent_return_value_window_renders() {
    // The guard fires only on torn reads: a window whose
    // `rv_counts` sums equal their `returned` deltas renders, with
    // the return-value counts carried into the detail row.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let limits = limits_with_rvs(&scene.plan, 4);
    let before = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        &vec![vec![(0, 100)]; scene.plan.slots.len()],
        window_of(10, 20),
    );
    let window = open_k0_window(
        resolved,
        limits,
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let after = scripted_read_with_rvs(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &[(110, 110, 0), (110, 110, 0), (104, 104, 0), (110, 110, 0)],
        &[
            vec![(0, 110)],
            vec![(0, 110)],
            vec![(0, 104)],
            vec![(0, 110)],
        ],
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
        "a consistent window renders"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    let detail = section.get("detail").expect("detail renders");
    let rows = detail["rows"].as_array().expect("detail rows");
    assert_eq!(rows.len(), 1, "detail carries only the selected slot");
    assert_eq!(rows[0]["entered"], serde_json::json!(4));
    assert_eq!(rows[0]["returned"], serde_json::json!(4));
    assert_eq!(rows[0]["rv_counts"], serde_json::json!({"0": 4}));
}

#[test]
fn k0_truncation_and_retired_voids_as_broad_stopping() {
    // Precedence: truncation growth beats a retired slot —
    // contract step 1 wins over step 2, so the word pins the order.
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
    let window = open_k0_window_with_losses(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        [0, 0],
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let mut retired = scene.plan.clone();
    retired.slots.retain(|slot| slot.index != 2);
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    close_k0_window_with_losses(
        window,
        &retired,
        Ok(after),
        k0_clean(),
        true,
        [0, 1],
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_stopping"),
        "truncation beats retired"
    );
}

#[test]
fn k0_ring_loss_and_failed_read_voids_as_caller_changed() {
    // Precedence: ring-loss growth beats a failed close read —
    // contract step 3 wins over step 4, so the word pins the order.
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
    let window = open_k0_window_with_losses(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        [0, 0],
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Err(ReadStage::BankQuarantined),
        k0_clean(),
        true,
        [1, 0],
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "ring loss beats a failed read"
    );
}

#[test]
fn k0_exec_before_selection_stamp_ignored() {
    // The selection stamp is the selection read's start (window
    // 10→20 here): the read stamps `started` before any bank access
    // and `finished` after it, so an exec between the selected
    // slot's read and the read's end could mix old- and new-image
    // calls. Only an exec strictly before the start is outside the
    // window (the owned child's startup exec); a tie at the start,
    // an exec inside the read and any later exec void.
    for (label, hook_ts, expect_void) in [
        ("before", 9, false),
        ("at-start", 10, true),
        ("inside", 15, true),
        ("after", 21, true),
    ] {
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
        let window = open_k0_window_with_losses(
            resolved,
            limits_consistent(&scene.plan),
            scene.pool.reserver(),
            Ok(before),
            k0_clean(),
            [0, 0],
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
        let exec = k0_facts_after(7, |tap| {
            tap.observe_record(&k0_exec_record(7, hook_ts));
        });
        close_k0_window_with_losses(
            window,
            &scene.plan,
            Ok(after),
            Ok(Some(exec)),
            true,
            [0, 0],
            &mut ledger,
        );
        let record = ledger.selection.as_ref().expect("selection records");
        if expect_void {
            assert_eq!(
                record.refusal,
                Some("promotion_caller_changed"),
                "{label} exec voids"
            );
        } else {
            assert_eq!(record.refusal, None, "{label} exec is outside the window");
            let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
            let section = &composed["evidence"]["selected_detail"];
            assert!(section.get("detail").is_some(), "{label}: detail renders");
        }
    }
}

#[test]
fn k0_tail_exec_before_selection_stamp_ignored() {
    // A tail EXEC stamped strictly before the selection read's start
    // (window 10→20 here) is outside the window and is ignored. A
    // tie at the start, an EXEC inside the read and any later tail
    // EXEC void.
    for (label, hook_ts, expect_void) in [
        ("before", 9, false),
        ("at-start", 10, true),
        ("inside", 15, true),
        ("after", 21, true),
    ] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        let pid = resolved.original.pid();
        let generation = NonZeroU64::new(BROAD_GENERATION).unwrap();
        let before = scripted_read_consistent(
            &scene.pool,
            &scene.plan,
            generation,
            CounterMode::Counts,
            &counts_for(&scene.plan, 100, 100),
            window_of(10, 20),
        );
        let window = open_k0_window_with_losses(
            resolved,
            limits_consistent(&scene.plan),
            scene.pool.reserver(),
            Ok(before),
            k0_clean(),
            [0, 0],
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
        let tail = vec![k0_exec_record(pid, hook_ts)];
        close_k0_window_with_tail_and_losses(
            window,
            &scene.plan,
            Ok(after),
            k0_clean(),
            true,
            &tail,
            0,
            [0, 0],
            &mut ledger,
        );
        let record = ledger.selection.as_ref().expect("selection records");
        if expect_void {
            assert_eq!(
                record.refusal,
                Some("promotion_caller_changed"),
                "{label} tail exec voids"
            );
        } else {
            assert_eq!(
                record.refusal, None,
                "{label} tail exec is outside the window"
            );
            let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
            let section = &composed["evidence"]["selected_detail"];
            assert!(section.get("detail").is_some(), "{label}: detail renders");
        }
    }
}

#[test]
fn k0_tail_exit_then_exec_voids_as_changed() {
    // PID reuse: the original exits and a later process with the
    // same PID execs. The exit ends cleanly (K0-4) but the later
    // exec still voids as caller-changed — any later record for
    // the PID after the exit voids.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let pid = resolved.original.pid();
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
    let tail = vec![k0_exit_record(pid, 100), k0_exec_record(pid, 200)];
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &tail,
        0,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "a later exec after an exit still voids"
    );
}

#[test]
fn k0_tail_zero_ts_records_void_as_changed() {
    // A clock fault (zero timestamp) never hides inside the
    // selection window, even though 0 is below every stamp. The
    // zero-ts exec comes first and voids on its kind, so this twin
    // pins the exec arm; `k0_tail_lone_zero_ts_exit_voids_as_changed`
    // pins the zero-ts exit arm on its own.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let pid = resolved.original.pid();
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
    let tail = vec![k0_exec_record(pid, 0), k0_exit_record(pid, 0)];
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &tail,
        0,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "zero-ts tail records void instead of hiding in the window"
    );
}

#[test]
fn k0_tail_lone_zero_ts_exit_voids_as_changed() {
    // A lone zero-timestamp leader exit (a clock fault) voids as
    // caller-changed on its own: the exit arm, not an exec beside
    // it, carries the void. A stamped exit ends the window cleanly
    // (K0-4), so only the zero stamp separates the two.
    for (label, hook_ts, expect_void) in [("zero", 0, true), ("stamped", 25, false)] {
        let pool = test_pool();
        let scene = stage_single_provider(pool, 4);
        let mut ledger = SelectionLedger::new();
        let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
            .expect("live name resolves for the K0 window");
        let pid = resolved.original.pid();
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
        let tail = vec![k0_exit_record(pid, hook_ts)];
        close_k0_window_with_tail(
            window,
            &scene.plan,
            Ok(after),
            k0_clean(),
            true,
            &tail,
            0,
            &mut ledger,
        );
        let record = ledger.selection.as_ref().expect("selection records");
        if expect_void {
            assert_eq!(
                record.refusal,
                Some("promotion_caller_changed"),
                "{label}: a lone zero-ts exit voids"
            );
        } else {
            assert_eq!(record.refusal, None, "{label}: a stamped exit ends cleanly");
            let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
            let section = &composed["evidence"]["selected_detail"];
            assert!(section.get("detail").is_some(), "{label}: detail renders");
        }
    }
}
