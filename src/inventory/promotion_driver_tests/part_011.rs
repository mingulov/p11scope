
#[test]
fn unlatched_hold_names_terminal_commit_latch() {
    // The second terminal-commit arm: a requested but unlatched hold
    // (settle bound, second stop) admits no abandon, but its forced
    // finish still commits, still finalizes the staged receipt, and
    // must still name the latch it sets.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    lane.mark_collected_finish_requested();
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "settle bound",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        latched.get(),
        "the forced-finish commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the unlatched hold names its commit latch once: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}

#[test]
fn hold_does_not_repeat_pre_latched_coverage_cause() {
    // The negative twin: a cause latched before the hold is named
    // once by the stop-path owner from the shell stop cell at the
    // hold's end; the armed named-gate keeps every later owner
    // call silent.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches before the hold"
    );
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    let warned = take_warned_for_test();
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "a pre-latched hold names its cause exactly once: {warned:?}"
    );
}

/// The fix-2 repro twins: a latch the counts once-gate never saw
/// (set after an already-disclosed winding, or after the last
/// disclosure on a path) must still be named exactly once, by the
/// stop-path owner at the end.
fn expected_terminal_commit_latch_line(domain: crate::attach::capture::NativeDomainId) -> String {
    let cause = terminal_commit_latch_cause();
    let expected = format!("p11scope: semantic coverage failed: domain={domain:?} {cause}");
    assert_eq!(
        expected,
        format!(
            "p11scope: semantic coverage failed: domain={domain:?} receipt-read refusal=audit at=4242"
        )
    );
    expected
}

#[test]
fn hold_names_prelatched_cause_for_already_disclosed_winding() {
    // Ember/savant repro: the winding disclosure ran while
    // unlatched and armed the counts gate; the latch landed after,
    // before the hold snapshot. The silent hold must still name it
    // exactly once.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    let mut coordinator = coordinator();
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let mut disclosed = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut disclosed),
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the silent hold still names the between-disclosure latch once"
    );
}

#[test]
fn winding_stop_then_hold_names_between_disclosure_latch() {
    // The end-to-end between-disclosure twin: a real winding stop
    // discloses while unlatched, a commit then latches through the
    // retiring lane, and the later hold names it exactly once.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let lane = joint_lane(io, false);
    let domain = lane.domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
    driver.record_unjoined_winding_gap();
    assert!(
        !latched.get(),
        "the winding stop discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    let winding_lane = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .seat
        .lane_mut();
    driver
        .coordinator
        .commit_batch_with_semantics(false, winding_lane)
        .expect("the between-disclosure commit finalizes");
    assert!(
        latched.get(),
        "the between-disclosure commit latched the lane"
    );
    let lane = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .seat
        .unseat()
        .expect("winding lane");
    let disclosed = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .stop_disclosed;
    assert!(disclosed, "the winding stop armed the counts gate");
    let mut warn = WarnSink {
        display: &mut driver.display,
    };
    let mut held = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut *driver.coordinator,
        "joint finish abandoned for exit",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the winding stop still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the later hold names the between-disclosure latch once: {warned:?}"
    );
}

#[test]
fn join_tail_names_prelatched_cause_for_already_disclosed_winding() {
    // Savant join-tail twin: the winding disclosure ran while
    // unlatched; the latch landed after; the join tail (no hold on
    // this path) must still name it exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
    let winding = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane");
    winding.seat.set_finish(JointFinishDriver::Published);
    winding.stop_disclosed = true;
    let mut sink = Vec::new();
    let wound_down = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .seat
        .lane_mut()
        .expect("winding lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    assert!(!driver.poll_joint_winding(), "the tail stops at completion");
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the join tail names the between-disclosure latch once"
    );
}

#[test]
fn retry_names_coverage_latched_by_retry_commit() {
    // Ember site-1 retry twin: the terminal sequence discloses while
    // unlatched, its finish commit fails, and the stale retry commit
    // latches through the kept lane. The retry must name it once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat.install(wind_down_lane(io));
    let domain = driver.seat.lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_taken() && driver.seat.staged(),
        "the failed Finish stays staged behind its kept lane"
    );
    assert!(
        !latched.get(),
        "nothing latched before the retry: the disclosure ran healthy"
    );
    // Drain the failed Finish batch #1 left pending (receiptless, so
    // it validates nothing): the retry must finalize the receipt.
    let kept = driver.seat.lane_mut().expect("kept lane");
    driver
        .coordinator
        .commit_batch_with_semantics(false, Some(kept))
        .expect("the drain finalizes the receiptless batch");
    assert!(!latched.get(), "the receiptless drain latches nothing");
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver
        .seat
        .lane_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        latched.get(),
        "the retry commit validated the staged receipt"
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
        "the retry names its commit latch once: {warned:?}"
    );
}

#[test]
fn final_disclosures_name_prelatched_seated_lane() {
    // Savant backstop twin (seated): a pre-latched seated lane at
    // run end is named exactly once by the final dispatcher.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.seat.install(lane);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the final dispatcher names the seated latch once"
    );
}

#[test]
fn final_disclosures_name_prelatched_retiring_lane() {
    // Savant backstop twin (retiring): a pre-latched retiring lane
    // at run end is named exactly once by the final dispatcher.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the final dispatcher names the retiring latch once"
    );
}

#[test]
fn terminal_sequence_names_prelatched_cause_once() {
    // Site-1 pre-latched twin: the terminal sequence discloses its
    // counts, the owner names the latch right after, and the later
    // final dispatcher stays silent through the armed gate.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.seat.install(lane);
    driver.run_semantic_terminal_sequence();
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert!(
        stop.is_some(),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    assert_eq!(
        coverage,
        vec![&expected],
        "the sequence names the pre-latched cause once: {warned:?}"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "the armed dispatcher stays silent for the named lane"
    );
}

#[test]
fn terminal_sequence_names_cause_latched_by_terminal_commit() {
    // Site-1 commit twin: a staged receipt validates during the
    // sequence's own commits, latching past nothing the disclosure
    // saw; the owner names it once right after the stop line.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat.install(wind_down_lane(io));
    let domain = driver.seat.lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver.run_semantic_terminal_sequence();
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<usize> = warned
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("semantic coverage failed"))
        .map(|(index, _)| index)
        .collect();
    assert!(
        stop.is_some(),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    assert_eq!(
        coverage.len(),
        1,
        "the sequence names its commit latch exactly once: {warned:?}"
    );
    assert_eq!(warned[coverage[0]], expected, "the line names the cause");
    assert!(
        stop < coverage.first().copied(),
        "the coverage line follows the stop line: {warned:?}"
    );
}

#[test]
fn final_handoff_names_prelatched_cause_once() {
    // Site-3 twin: a pre-latched finished lane hands off; the
    // handoff discloses its counts and the owner names the latch
    // before the lane shell releases.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.seat.install(lane);
    let mut sink = Vec::new();
    let wound_down = driver
        .seat
        .lane_mut()
        .expect("lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    driver.complete_final_joint_lane();
    assert!(
        driver.seat.is_empty(),
        "the handoff still releases the lane"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the handoff still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the handoff names the pre-latched cause once: {warned:?}"
    );
}

#[test]
fn join_tail_names_prelatched_cause_with_counts() {
    // Join-tail undisclosed twin: the winding never disclosed, the
    // lane is pre-latched, and the join names counts and cause
    // together, exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
    driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .seat.set_finish(JointFinishDriver::Published);
    let mut sink = Vec::new();
    let wound_down = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .seat
        .lane_mut()
        .expect("winding lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    assert!(!driver.poll_joint_winding(), "the tail stops at completion");
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the undisclosed join still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the join names the pre-latched cause once: {warned:?}"
    );
}

#[test]
fn final_disclosures_stay_silent_without_latch() {
    // Dispatcher healthy twin: a run that never latches prints no
    // cause line for either the seated or the retiring lane.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat.install(wind_down_lane(WindDownIo::completing()));
    driver.retiring = Some(RetiringDomain::winding(
        LaneSeat::new(Some(wind_down_lane(WindDownIo::completing()))),
        false,
    ));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy dispatcher stays silent"
    );
}

#[test]
fn final_disclosures_name_latch_after_first_dispatch() {
    // Dispatcher late-latch twin: an unlatched first dispatch arms
    // nothing, so a commit that latches after still gets named once
    // by the second dispatch.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat.install(wind_down_lane(io));
    let domain = driver.seat.lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "the unlatched first dispatch stays silent"
    );
    assert!(
        !driver
            .seat
            .lane()
            .expect("lane")
            .coverage_cause_named(),
        "the silent dispatch arms no gate"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    let lane = driver.seat.lane_mut().expect("lane");
    driver
        .coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .expect("the late commit finalizes");
    assert!(latched.get(), "the late commit latched the lane");
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the second dispatch names the late latch once"
    );
}

#[test]
fn final_disclosures_name_capture_commit_latch() {
    // Savant site-1 tail twin end to end: the terminal sequence
    // discloses healthy, a later tail commit validates a surviving
    // receipt and latches, and the final dispatcher names it once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat.install(wind_down_lane(io));
    let domain = driver.seat.lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.run_semantic_terminal_sequence();
    assert!(
        !latched.get(),
        "the terminal sequence discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver.commit_tail_disclosure("settled aggregate disclosure");
    assert!(latched.get(), "the tail commit latched the lane");
    driver.commit_terminal_disclosures_for_final(true, false);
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
        "the dispatcher names the tail-commit latch once: {warned:?}"
    );
}

#[test]
fn legacy_reap_names_latched_cause_on_join() {
    // Ember F2 Joined twin: a latched legacy winding reaps through
    // into_wound_down_session, which consumes the lane. The reap
    // must name the latch before consuming it; the later dispatcher
    // stays silent.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    lane.finish_semantic_stop();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), false));
    assert!(
        driver.poll_legacy_winding(),
        "the healthy winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the reap names the latch once and the dispatcher stays silent"
    );
}

#[test]
fn legacy_reap_names_latched_cause_on_failure() {
    // Ember F2 Failed twin: a latched legacy winding whose detach
    // fails is exit-held; the reap still names the latch first.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    io.fail_poll = true;
    let mut lane = wind_down_lane(io);
    lane.finish_semantic_stop();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), false));
    assert!(
        driver.poll_legacy_winding(),
        "the failing winding reaps through the hold"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the failed reap names the latch once and the dispatcher stays silent"
    );
}

#[test]
fn legacy_reap_stays_silent_without_latch() {
    // Reap healthy twin: an unlatched legacy winding reaps and the
    // dispatcher runs with no cause line anywhere.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    lane.finish_semantic_stop();
    driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), false));
    assert!(
        driver.poll_legacy_winding(),
        "the healthy winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy reap and dispatcher stay silent"
    );
}

#[test]
fn legacy_reap_names_tick_commit_latch() {
    // Ember F2 end-to-end chain: the terminal sequence discloses
    // healthy, a later tick commit validates a surviving receipt
    // and latches, the retry finds nothing staged, the wind-down
    // transfers the lane, and the reap names the latch once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.seat.install(wind_down_lane(io));
    let domain = driver.seat.lane().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    driver.run_semantic_terminal_sequence();
    assert!(
        !latched.get(),
        "the terminal sequence discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver
        .commit_with_acquisition(false, None)
        .expect("the tick commit finalizes");
    assert!(latched.get(), "the tick commit latched the lane");
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.seat.is_empty(),
        "the wind-down transfers the lane to retiring"
    );
    assert!(
        driver.poll_legacy_winding(),
        "the transferred winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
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
        "the reap names the tick-commit latch once: {warned:?}"
    );
}
