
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
