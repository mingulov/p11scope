
#[test]
fn k0_owned_run_refuses_by_name_without_comparable_clocks() {
    // K0-3 fallback: owned `run` without comparable clock origins
    // refuses up front as scope-unsupported (its startup exec could
    // not be bounded); with comparable clocks it opens, and a
    // `--pid` target opens either way.
    assert_eq!(
        k0_owned_clock_refusal(true, false).map(|refusal| refusal.name()),
        Some("promotion_scope_unsupported"),
        "owned run without comparable clocks refuses by name"
    );
    assert_eq!(
        k0_owned_clock_refusal(true, true).map(|refusal| refusal.name()),
        None,
        "owned run with comparable clocks opens"
    );
    assert_eq!(
        k0_owned_clock_refusal(false, false).map(|refusal| refusal.name()),
        None,
        "--pid opens without comparable clocks (no stamp needed)"
    );
    assert_eq!(
        k0_owned_clock_refusal(false, true).map(|refusal| refusal.name()),
        None,
        "--pid opens with comparable clocks"
    );
}

/// The production body of `open_k0_production`, for the call-site
/// pins below.
fn open_k0_production_body() -> &'static str {
    let production =
        crate::test_support::split_sources::production("src/metrics/selected_detail_driver.rs");
    let open = production
        .find("pub(crate) fn open_k0_production(")
        .expect("K0 open");
    let body = &production[open..];
    let end = body.find("\n}\n").expect("K0 open end");
    &body[..end]
}

#[test]
fn open_k0_production_consults_the_owned_clock_refusal() {
    // Only the pure helper is unit-tested, so deleting the call
    // inside `open_k0_production` would stay green. Pin the call
    // and its order: the clock read precedes the refusal, which
    // precedes the window open. The exact clock-read line kills a
    // `comparable = true` mutant.
    let body = open_k0_production_body();
    let comparable = body
        .find("let comparable = clock_origins_comparable();")
        .expect("the open reads comparable clocks");
    let refusal = body
        .find("k0_owned_clock_refusal(owned, comparable)")
        .expect("the open consults the owned-clock refusal");
    let open = body
        .find("open_k0_window_with_losses(")
        .expect("the open opens the window");
    assert!(
        comparable < refusal && refusal < open,
        "the clock read precedes the refusal, which precedes the window open"
    );
}

#[test]
fn open_k0_production_names_the_clock_cause_on_refusal() {
    // The owned-run clock refusal names its clock cause on
    // stderr, so an operator seeing
    // `promotion_scope_unsupported` learns why.
    let body = open_k0_production_body();
    assert!(
        body.contains("try_stderr_line"),
        "the owned-clock refusal names its cause on stderr"
    );
    assert!(
        body.contains("clock_origins_incomparable_reason"),
        "the cause comes from the clock reason"
    );
}

/// The refusal of a window over a healthy selection, opened and closed with
/// these witness facts and these capture facts.
fn k0_window_refusal(
    witness: [LifecycleFacts; 2],
    capture: [crate::render::CaptureFacts; 2],
) -> Option<&'static str> {
    let scene = stage_single_provider(test_pool(), 4);
    let mut ledger = SelectionLedger::new();
    let resolved = k0_stage(&scene, "C_Toggle0002", &mut ledger).unwrap();
    let read = |calls, window| {
        scripted_read_consistent(
            &scene.pool,
            &scene.plan,
            NonZeroU64::new(BROAD_GENERATION).unwrap(),
            CounterMode::Counts,
            &counts_for(&scene.plan, calls, calls),
            window,
        )
    };
    let window = open_k0_window_with_losses(
        resolved,
        limits_consistent(&scene.plan),
        scene.pool.reserver(),
        Ok(read(100, window_of(10, 20))),
        Ok(Some(witness[0])),
        k0_comparable_losses(&capture[0]),
        &mut ledger,
    )
    .unwrap();
    close_k0_window_with_losses(
        window,
        &scene.plan,
        Ok(read(110, window_of(20, 30))),
        Ok(Some(witness[1])),
        true,
        k0_comparable_losses(&capture[1]),
        &mut ledger,
    );
    assert_eq!(
        ledger.detail.is_some(),
        ledger.selection.as_ref().unwrap().refusal.is_none()
    );
    ledger.selection.as_ref().unwrap().refusal
}

#[test]
fn k0_exit_after_the_startup_exec_is_not_another_program() {
    // The window of a `run` child opens after its own startup exec was
    // recorded. The records that follow decide.
    let facts = |later: &[DiscoveryRecord]| {
        k0_facts_after(7, |tap| {
            tap.observe_record(&k0_exec_record(7, 200));
            later.iter().for_each(|record| tap.observe_record(record));
        })
    };
    for (what, later, refusal) in [
        ("an exit", vec![k0_exit_record(7, 300)], None),
        (
            "an exec",
            vec![k0_exec_record(7, 300)],
            Some("promotion_caller_changed"),
        ),
        (
            "an exec and then an exit",
            vec![k0_exec_record(7, 300), k0_exit_record(7, 400)],
            Some("promotion_caller_changed"),
        ),
        (
            "an exit without a time stamp",
            vec![k0_exit_record(7, 0)],
            Some("promotion_caller_changed"),
        ),
    ] {
        assert_eq!(
            k0_window_refusal([facts(&[]), facts(&later)], Default::default()),
            refusal,
            "{what}"
        );
    }
}
