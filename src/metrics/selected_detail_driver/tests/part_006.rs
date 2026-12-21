
#[test]
fn k0_tail_exec_voids_detail() {
    // A tail EXEC for the selected caller — staged after the last
    // loop drain, past the pre-quiescence snapshot — voids as
    // caller-changed. The witness facts stay clean; only the tail
    // hits.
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
    let tail = vec![k0_exec_record(pid, 200)];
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
        "a tail exec voids the detail"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}

#[test]
fn k0_tail_exit_renders_clean_end() {
    // K0-4: a tail leader exit ends the window cleanly and renders,
    // because the counter bank's probes are bound to the original
    // task. (Was promotion_caller_retired before the task-binding
    // ruling.)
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
    let tail = vec![k0_exit_record(pid, 200)];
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
        None,
        "a tail exit ends cleanly"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_some());
}

#[test]
fn k0_tail_malformed_voids_as_changed() {
    // A malformed tail record fails closed as caller-changed: the
    // witness would have faulted on it had the tap been live.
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
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &[],
        1,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "a malformed tail fails closed"
    );
}

#[test]
fn k0_tail_other_pid_ignores() {
    // Preservation: a tail EXEC for a different PID leaves the
    // window alone — the scan matches the selected caller only.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger)
        .expect("live name resolves for the K0 window");
    let other = resolved.original.pid().wrapping_add(7);
    assert_ne!(other, resolved.original.pid());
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
    let tail = vec![k0_exec_record(other, 200)];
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
        None,
        "another PID's tail exec is not our caller"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_some());
}

#[test]
fn k0_no_tail_records_unchanged() {
    // Preservation: an empty tail through the tail close leaves a
    // healthy window unchanged — the same success as the plain
    // close.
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
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &[],
        0,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        None,
        "an empty tail changes nothing"
    );
}

#[test]
fn k0_unclean_and_retired_voids_as_broad_stopping() {
    // Precedence: an unclean close boundary beats a retired slot —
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
    close_k0_window(window, &retired, Ok(after), k0_clean(), false, &mut ledger);
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_stopping"),
        "unclean beats retired"
    );
}

#[test]
fn k0_retired_and_exec_voids_as_not_published() {
    // Precedence: a retired slot beats an in-window exec —
    // contract step 2 wins over step 3, so the word pins the order.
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
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        generation,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let exec = k0_facts_after(7, |tap| {
        tap.observe_record(&k0_exec_record(7, 200));
    });
    close_k0_window(
        window,
        &retired,
        Ok(after),
        Ok(Some(exec)),
        true,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("not_published"),
        "retired beats exec"
    );
}

#[test]
fn k0_exec_and_failed_read_voids_as_caller_changed() {
    // Precedence: an in-window exec beats a failed close read —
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
    let window = open_k0_window(
        resolved,
        limits_for(&scene.plan),
        scene.pool.reserver(),
        Ok(before),
        k0_clean(),
        &mut ledger,
    )
    .expect("a healthy selection-time read opens the window");
    let exec = k0_facts_after(7, |tap| {
        tap.observe_record(&k0_exec_record(7, 200));
    });
    close_k0_window(
        window,
        &scene.plan,
        Err(ReadStage::BankQuarantined),
        Ok(Some(exec)),
        true,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "exec beats a failed read"
    );
}

#[test]
fn k0_terminal_outer_malformed_voids_detail() {
    // A malformed OUTER item in the Q-bounded terminal drain fails
    // closed through the real observed drain: the scripted outer
    // item rides into the tail (the Q-bounded poll bypasses the
    // PID tap, so the tail is its only witness) and the close
    // voids as caller-changed.
    use crate::discovery::engine::Engine;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::events::DiscoveryItem;

    let (mut engine, _owner) = Engine::retiring_loader_context(std::process::id());
    let mut session = ScriptedSession::default();
    session
        .dequeues
        .push_back(Ok(Some(DiscoveryItem::Malformed)));
    let mut tail_records = Vec::new();
    let mut tail_malformed = 0u64;
    let mut post_q = false;
    engine
        .drain_discovery_terminal_to_position_observed(
            &mut session,
            0,
            &mut post_q,
            &mut |record: &DiscoveryRecord| tail_records.push(*record),
            &mut |count: u64| {
                tail_malformed = tail_malformed.saturating_add(count);
            },
        )
        .expect("the scripted terminal drain applies");
    assert!(!post_q, "the scripted Q never moves past its stop");
    assert_eq!(
        tail_malformed, 1,
        "the outer malformed item reaches the tail"
    );
    assert_eq!(
        engine.malformed_discovery_for_test(),
        1,
        "the drain accounts the outer item as malformed"
    );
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
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        &tail_records,
        tail_malformed,
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("promotion_caller_changed"),
        "an outer malformed voids the detail"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}

#[test]
fn k0_tail_exec_and_retired_voids_as_not_published() {
    // Precedence: a retired slot beats a tail exec — contract
    // step 2 wins over step 3, so the word pins the order.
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
    let tail = vec![k0_exec_record(pid, 200)];
    close_k0_window_with_tail(
        window,
        &retired,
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
        Some("not_published"),
        "retired beats a tail exec"
    );
}

#[test]
fn k0_tail_exec_and_failed_read_voids_as_caller_changed() {
    // Precedence: a tail exec beats a failed close read —
    // contract step 3 wins over step 4, so the word pins the
    // order.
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
    let tail = vec![k0_exec_record(pid, 200)];
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Err(ReadStage::BankQuarantined),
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
        "a tail exec beats a failed read"
    );
}

#[test]
fn k0_witness_break_and_tail_exec_voids_as_caller_changed() {
    // K0-4: the witnessed break is ignored (exit ends cleanly) and
    // the tail exec voids as caller-changed. (Was within-step-3
    // precedence before the task-binding ruling removed the
    // retired bullet.)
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
    let tail = vec![k0_exec_record(pid, 200)];
    close_k0_window_with_tail(
        window,
        &scene.plan,
        Ok(after),
        Ok(Some(break_only)),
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
        "a tail exec beats a witnessed break"
    );
}

#[test]
fn k0_discovery_loss_growth_voids_as_changed() {
    // Ring loss, state failures or bounded-read failures growing
    // inside the window void as caller-changed: a lifecycle record
    // for the watched process may have gone unread.
    for (label, before_losses, after_losses) in [
        ("ring", [0, 0, 0, 0], [1, 0, 0, 0]),
        ("state", [0, 0, 0, 0], [0, 1, 0, 0]),
        ("read", [0, 0, 0, 0], [0, 0, 1, 0]),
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
        let window = open_k0_window_with_losses(
            resolved,
            limits_for(&scene.plan),
            scene.pool.reserver(),
            Ok(before),
            k0_clean(),
            before_losses,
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
        close_k0_window_with_losses(
            window,
            &scene.plan,
            Ok(after),
            k0_clean(),
            true,
            after_losses,
            &mut ledger,
        );
        assert_eq!(
            ledger
                .selection
                .as_ref()
                .expect("selection records")
                .refusal,
            Some("promotion_caller_changed"),
            "{label} growth voids the detail"
        );
        let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
        let section = &composed["evidence"]["selected_detail"];
        assert!(section.get("detail").is_none(), "{label}: no detail");
        assert!(
            section.get("aggregate").is_none(),
            "{label}: no window aggregate"
        );
    }
}

#[test]
fn k0_discovery_truncation_growth_voids_as_stopping() {
    // Truncation growing inside the window — including a terminal
    // drain that stopped at its allowance — voids as
    // broad-stopping: terminal work is unfinished.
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
        [0, 0, 0, 0],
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
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Ok(after),
        k0_clean(),
        true,
        [0, 0, 0, 1],
        &mut ledger,
    );
    assert_eq!(
        ledger
            .selection
            .as_ref()
            .expect("selection records")
            .refusal,
        Some("broad_stopping"),
        "truncation growth voids the detail"
    );
    let composed = with_selected_detail(serde_json::json!({"evidence": {}}), &ledger);
    let section = &composed["evidence"]["selected_detail"];
    assert!(section.get("detail").is_none());
    assert!(section.get("aggregate").is_none());
}
