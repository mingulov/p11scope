
/// Drop the cause carrier (reinstall healthy I/O over the
/// latching one, the way a take drops the live capture), then
/// prove the stop-path owner still names the synced cause
/// exactly once.
fn reinstall_carrier_and_expect_named(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    cause: &crate::semantic_capture::CoverageFailureCause,
    expected: &str,
) {
    assert_eq!(
        lane.coverage_cell(),
        Some(cause.clone()),
        "the latch is in the lane's cell"
    );
    lane.install_test_io(Box::new(NoCauseOwner));
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the reinstalled carrier holds no cause"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected.to_string()],
        "the owner names the synced cause after the carrier drop"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
}

#[test]
fn stop_cell_keeps_first_latch() {
    // First-wins: a later latch with a different cause must not
    // overwrite the cell, and the stop still names the first one
    // after its carrier is gone.
    take_warned_for_test();
    let first = terminal_commit_latch_cause();
    let mut lane = coverage_stop_shell_lane();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(first.clone());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    let mut later = WindDownIo::completing();
    later.validate_audit_latch = Some(owner_unit_cause());
    lane.install_test_io(Box::new(later));
    assert!(
        latch_lane_through_validate(&mut lane).is_err(),
        "the second carrier latches too"
    );
    assert_eq!(
        lane.coverage_cell(),
        Some(first.clone()),
        "the later latch leaves the first one in place"
    );
    reinstall_carrier_and_expect_named(&mut lane, &first, &expected);
}

#[test]
fn retry_names_coverage_latched_by_failing_retry_commit() {
    // Ember F4 failure-arm twin: the retry commit finalizes the
    // staged receipt (latching first, since finalization precedes
    // publication) but its publication fails. The retry owner
    // still names the latch exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat_mut().install(wind_down_lane(io));
    let domain = driver.seat().lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat().is_taken() && driver.seat().staged(),
        "the failed Finish stays staged behind its kept lane"
    );
    assert!(
        !latched.get(),
        "nothing latched before the retry: the disclosure ran healthy"
    );
    // Drain the failed Finish batch #1 left pending (receiptless, so
    // it validates nothing): the retry must finalize the receipt.
    let (seat, coordinator, _) = driver.step_parts();
let kept = seat.lane_mut().expect("kept lane");
    coordinator
        .commit_batch_with_semantics(false, Some(kept))
        .expect("the drain finalizes the receiptless batch");
    assert!(!latched.get(), "the receiptless drain latches nothing");
    stage_unvalidated_current_receipt(driver.coordinator_mut(), domain);
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    // The one-shot flag was consumed by the first failure: arm it
    // again so the retry's own publication fails past finalization.
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        latched.get(),
        "the failing retry commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the failed retry names its commit latch once: {warned:?}"
    );
}

#[test]
fn final_disclosures_name_both_latched_lanes() {
    // Ember F4 / savant-2 both-latched twin: the once-gate lives
    // on the lane (a per-driver gate would drop the second lane's
    // latch), so a seated and a retiring lane latched in the same
    // run each get their own line from the final dispatcher. Each
    // line names its lane's domain, so the two lines are
    // distinguishable even when both lanes latched the same cause.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated_io = WindDownIo::completing();
    seated_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut seated = wind_down_lane(seated_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut seated),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the seated twin latches through real validation"
    );
    let seated_line = expected_terminal_commit_latch_line(seated.domain());
    let mut retiring_io = WindDownIo::completing();
    retiring_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut retiring = wind_down_lane(retiring_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut retiring),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the retiring twin latches through real validation"
    );
    let retiring_line = expected_terminal_commit_latch_line(retiring.domain());
    assert_ne!(
        seated_line, retiring_line,
        "the two lanes' lines name different domains"
    );
    driver.seat_mut().install(seated);
    driver.selected_mut().retire(RetiringDomain::winding(LaneSeat::new(Some(retiring)), false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![seated_line, retiring_line],
        "the dispatcher names each latched lane once, on its own line"
    );
}
