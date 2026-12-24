
#[test]
fn retained_stuck_joint_publication_holds_for_report_within_bound() {
    // A Joint commit stuck Pending past the retained wall bound is
    // held so the report still writes: the hold names its own gap,
    // marks the summary Partial, drops the hold error (exit 0),
    // and the pump finalizes past the held lane. The sticky
    // Pending stands in for the unbounded production wedge;
    // without the bound this test never ends.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_commit_pending(true);
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    assert!(outcome.retained.is_some(), "the deadline retains the run");
    let (run, error) = retained_run_of(outcome);
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let started = std::time::Instant::now();
    let (stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        std::time::Duration::from_millis(200),
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "the bound ends a stuck publication finitely"
    );
    assert!(
        stopped.is_some() || error.is_none(),
        "the retained run finalizes"
    );
    assert!(error.is_none(), "the bound hold folds no run error");
    assert!(driver.seat().is_empty(), "the stuck lane is held for exit");
    assert!(
        !driver.seat().commit_pending(),
        "the held commit pends nothing"
    );
    assert!(
        driver.joint_first_error().get().is_none(),
        "the bound hold keeps no run error"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a bound-held lane reads partial"
    );
    let timeouts: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "retained joint publication timed out")
        .collect();
    assert_eq!(timeouts.len(), 1, "the bound hold is disclosed once");
    assert!(
        timeouts[0].1.contains("still pending") && timeouts[0].1.contains("report written"),
        "the gap words the hold in plain words: {:?}",
        timeouts[0].1
    );
}

#[test]
fn joint_poll_commit_healthy_run_carries_no_semantic_stop_gap() {
    // Healthy twin: legacy commits and unbegun-Joint fallbacks
    // publish with no "semantic lane stopped" gap; the gap fires
    // only on a real hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(wind_down_lane(WindDownIo::completing()));
    let legacy = driver.poll_commit(true);
    assert!(
        matches!(
            legacy,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a legacy commit publishes at once"
    );
    driver.seat_mut().unseat();
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    let fallback = driver.poll_commit(true);
    assert!(
        matches!(
            fallback,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "an unbegun Joint lane falls back and publishes"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy run discloses no lane stop"
    );
}

#[test]
fn joint_poll_commit_conversion_commit_failure_still_fails() {
    // Negative twin: the conversion commits the pass through the
    // coordinator, and a broad (non-semantic) commit failure still
    // fails the call: only semantic-lane refusals convert.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.seat_mut().install(lane);
    fail_next_classic_commit_for_test("broad commit exploded");
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a broad commit failure still fails the call");
    assert!(
        error.to_string().contains("broad commit exploded"),
        "the broad failure surfaces, not the converted refusal: {error:#}"
    );
    assert!(
        driver.seat().is_empty(),
        "the lane is already held past the failure"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the stop stages before the failed commit");
}

#[test]
fn joint_poll_commit_wedged_publication_names_semantic_cause() {
    // Wedged-publication mitigation: the machine latched after
    // physically preparing the commit, so the coordinator still
    // holds the unfinished Joint publication and the conversion's
    // plain commit refuses. The driver names the semantic cause
    // on stderr and in the error — never the internal
    // resume-original-frame message. A full hold-and-publish past
    // this wedge needs a coordinator abandon API (reported
    // residual); this twin pins the honest failure.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.seat_mut().install(lane);
    driver.on_tick();
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    super::take_warned_for_test();
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a wedged publication still fails the call");
    assert!(
        error.to_string().contains("semantic lane stopped"),
        "the error names the semantic cause: {error:#}"
    );
    assert!(
        !error.to_string().contains("must resume its original frame"),
        "never the internal message: {error:#}"
    );
    assert!(
        driver.seat().is_empty(),
        "the lane is already held past the failure"
    );
    let warned = super::take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.contains("unfinished joint publication")),
        "stderr names the wedge: {warned:?}"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the stop stages before the failed commit");
}

#[test]
fn joint_poll_commit_held_lane_wedge_names_cause() {
    // Terminal-commit twin (soak shape): the lane is already held
    // but the coordinator still holds its unfinished Joint
    // publication, so the plain commit refuses. The driver names
    // the semantic cause on stderr and in the error — never the
    // internal resume-original-frame message.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.seat().is_empty(), "the lane is already held");
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    super::take_warned_for_test();
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a wedged publication still fails the call");
    assert!(
        error.to_string().contains("semantic lane held"),
        "the error names the held lane: {error:#}"
    );
    assert!(
        !error.to_string().contains("must resume its original frame"),
        "never the internal message: {error:#}"
    );
    let warned = super::take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.contains("unfinished joint publication")),
        "stderr names the wedge: {warned:?}"
    );
}

#[test]
fn joint_poll_commit_live_legacy_wedge_propagates_raw() {
    // No-lie guard: a live legacy lane that hits the wedge shape
    // is NOT stopped, so its commit failure propagates unchanged.
    // Only the already-held lane renames.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(wind_down_lane(WindDownIo::completing()));
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("the failure still fails the call");
    assert!(
        error.to_string().contains("must resume its original frame"),
        "a live lane keeps the raw failure: {error:#}"
    );
}

#[test]
fn scan_terminal_prearm_commit_failure_stages_named_gap() {
    // A failing pre-arm terminal commit stages its named gap and the
    // tail continues: the run still ends clean and the staged gap
    // publishes with the next publication.
    let dir = private_tempdir();
    let path = dir.path().join("prearm.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        std::slice::from_ref(&path),
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(proved);
    assert!(coordinator.has_prearm(), "the pinning poses pre-arm");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.spies().commit_calls, 1, "exactly the pre-arm leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator()
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal prearm commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal prearm commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed pre-arm commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal prearm commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn scan_terminal_disclosure_commit_failure_stages_named_gap() {
    // No pre-arm: the unseated-seal disclosure runs the second leg,
    // and its commit failure stages the disclosure gap, never
    // aborting the tail.
    let mut coordinator = coordinator();
    assert!(!coordinator.has_prearm(), "no pre-arm poses the leg");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.spies().commit_calls, 1, "exactly the disclosure leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator()
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal disclosure commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal disclosure commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed disclosure commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal disclosure commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn tail_disclosure_guard_stages_each_subject_on_failure() {
    // The shared guard stages whatever subject the leg names: every
    // terminal disclosure fails closed under its own name.
    for subject in [
        "scan terminal prearm commit failed",
        "scan terminal disclosure commit failed",
        "scan terminal reclaim commit failed",
    ] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        fail_next_classic_commit_for_test("scripted tail commit failure");
        driver.commit_tail_disclosure(subject);
        let failures: Vec<(String, String)> = driver
            .coordinator()
            .registry()
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(candidate, _)| candidate == subject)
            .collect();
        assert_eq!(
            failures,
            vec![(
                subject.to_string(),
                "scripted tail commit failure".to_string()
            )],
            "the failed disclosure stages its subject: {subject}"
        );
    }
}

#[test]
fn tail_disclosure_guard_healthy_commit_publishes_silently() {
    // Healthy twin: without a fault the disclosure leg commits and
    // publishes its disclosure, staging no failure gap.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.spies().commit_calls, 1, "exactly the disclosure leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator()
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject.ends_with("commit failed"))
        .collect();
    assert!(
        failures.is_empty(),
        "a healthy tail stages no failure gap: {failures:?}"
    );
    let seal: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "key operations unavailable")
        .collect();
    assert_eq!(seal.len(), 1, "the healthy leg publishes its disclosure");
}

#[test]
fn scan_terminal_disclosures_ignore_reclaim_stall() {
    // The scan-only helper owns the pre-arm/newcomer/seal legs alone:
    // even with a stalled reclaim it stages no reclaim disclosure
    // (the all-lane reclaim helper owns that leg, unconditionally, so
    // stopped native-lane runs disclose it too).
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    assert!(coordinator.reclaim_counts().held > 0, "the stall is posed");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_scan_terminal_disclosures(false);
    // Published, not staged: the legs' own commits publish what they
    // stage, so only the published record proves the reclaim leg ran.
    let reclaim: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| {
            subject == "pass-heap reclaim stalled"
                || subject == "scan terminal reclaim commit failed"
        })
        .collect();
    assert!(
        reclaim.is_empty(),
        "the scan-only helper publishes no reclaim disclosure: {reclaim:?}"
    );
}

#[test]
fn scan_tail_reclaim_stall_discloses_exactly() {
    // The stopped (native-lane) shape runs only the reclaim helper:
    // with a posed stall it commits once and publishes the exact
    // stall gap. Both finals call this helper unconditionally, so
    // this twin covers the stopped shape of each; the unstopped
    // shape adds the scan-only helper beside it.
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.spies().commit_calls, 1, "the stalled leg commits once");
    let disclosed: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .collect();
    assert_eq!(
            disclosed,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the stall discloses exactly"
        );
}

#[test]
fn scan_tail_reclaim_commit_failure_stages_named_gap() {
    // Failure twin: when the reclaim commit fails, the reclaim leg
    // stages its named failure gap and the tail continues.
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.spies().commit_calls, 1, "the stalled leg commits once");
    let failures: Vec<(String, String)> = driver
        .coordinator()
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal reclaim commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal reclaim commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed reclaim commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal reclaim commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn scan_tail_reclaim_absent_commits_nothing() {
    // Negative twin: without a stall the reclaim helper attempts no
    // commit and stages nothing.
    let mut coordinator = coordinator();
    assert_eq!(
        coordinator.reclaim_counts(),
        ReclaimCounts {
            worker_busy: 0,
            held: 0,
            handed: 0,
            unavailable: 0,
        },
        "a fresh coordinator pends no reclaim"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.spies().commit_calls, 0, "no stall means no commit");
    let reclaim: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| {
            subject == "pass-heap reclaim stalled"
                || subject == "scan terminal reclaim commit failed"
        })
        .collect();
    assert!(
        reclaim.is_empty(),
        "no stall means no disclosure: {reclaim:?}"
    );
}

/// Stage the two pending settled aggregates the terminal
/// twins share (one unrouted filing, one INFO-lane receipt,
/// never settled): every terminal path must disclose both.
fn stage_two_pending_aggregates<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
) {
    coordinator.registry_mut().record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        5,
        vec![("NoFile".into(), 5)],
        0,
    );
    coordinator.registry_mut().publish();
    coordinator
        .registry_mut()
        .note_info_lane_receipt(Some("injected".into()), 3);
    assert_eq!(
        coordinator.registry().pending_aggregate_loss(),
        2,
        "both aggregates stage pending"
    );
}

#[test]
fn final_dispatcher_stopped_shape_discloses_reclaim_only() {
    // The stopped (native-lane) final path through the production
    // dispatcher: the scan-only legs are skipped and the reclaim
    // disclosure always runs. A posed stall publishes the exact
    // reclaim gap with exactly one commit, and a pending seal stays
    // undisclosed (the scan helper never runs).
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1, "only the reclaim leg commits");
    let published = gaps(&mut driver);
    let stall: Vec<(String, String)> = published
        .iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .cloned()
        .collect();
    assert_eq!(
            stall,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the stopped shape discloses the stall exactly"
        );
    assert!(
        published
            .iter()
            .all(|(subject, _)| subject != "key operations unavailable"),
        "the stopped shape runs no scan leg: {published:?}"
    );
}

#[test]
fn final_dispatcher_unstopped_shape_discloses_both() {
    // The unstopped final path through the production dispatcher:
    // the scan-only legs run (here the pre-arm close beside the
    // pending seal) and then the reclaim disclosure, one commit
    // each, both records exact.
    let dir = private_tempdir();
    let path = dir.path().join("prearm.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        std::slice::from_ref(&path),
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(proved);
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    driver.commit_terminal_disclosures_for_final(false, false);
    assert_eq!(driver.spies().commit_calls, 2, "one commit per leg group");
    let published = gaps(&mut driver);
    let stall: Vec<(String, String)> = published
        .iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .cloned()
        .collect();
    assert_eq!(
            stall,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the unstopped shape discloses the stall exactly"
        );
    let seal: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "key operations unavailable")
        .collect();
    assert_eq!(seal.len(), 1, "the unstopped shape publishes its seal");
}

#[test]
fn final_dispatcher_stopped_shape_discloses_settled_aggregates() {
    // The stopped (native-lane) shape discloses settled
    // aggregates through the one shared finish function: one
    // staged filing (unrouted) plus one direct note (INFO lane)
    // publish exactly two immutable rows with one extra commit.
    // Nothing else is posed, so the settle leg owns the commit.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1, "only the settle leg commits");
    let published = gaps(&mut driver);
    let settled: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic calls unrouted" || subject == "provider info")
        .collect();
    assert_eq!(
        settled,
        vec![
            (
                "semantic calls unrouted".to_string(),
                "5 calls shed without a route (NoFile=5) with 0 bindings".to_string()
            ),
            (
                "provider info".to_string(),
                "provider info unavailable: injected; 3 info endpoint(s) kept usage entries only"
                    .to_string()
            ),
        ],
        "the stopped shape discloses every pending aggregate exactly once"
    );
}

#[test]
fn final_dispatcher_unstopped_shape_discloses_settled_aggregates() {
    // The unstopped (scan-only/fallback) shape discloses settled
    // aggregates exactly like the stopped shape: no native
    // Finish exists on these paths, so the dispatcher leg is the
    // only disclosure. Same accumulation, same two rows, one
    // settle commit beside the scan legs' own (none posed here).
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_terminal_disclosures_for_final(false, false);
    assert_eq!(driver.spies().commit_calls, 1, "only the settle leg commits");
    let published = gaps(&mut driver);
    let settled: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic calls unrouted" || subject == "provider info")
        .collect();
    assert_eq!(settled.len(), 2, "both aggregates disclose: {settled:?}");
}

#[test]
fn every_terminal_dispatcher_shape_discloses_pending_aggregates() {
    // The fix4 terminal-path self-check: the classic and
    // dashboard finals both call the one shared dispatcher
    // with only these two flags, whose four shapes cover
    // every successful run mode (capture, scan-only,
    // scan-fallback; the capture-failure flag marks the
    // fallback tail). Each row stages the same two pending
    // aggregates and finishes through the production
    // dispatcher: every shape must disclose both rows exactly
    // once with nothing pending after. The remaining terminal
    // path, the failed-startup guard, is the fifth row, pinned
    // by failed_startup_discloses_settled_aggregates.
    for (stopped, capture_failed) in [(false, false), (true, false), (false, true), (true, true)] {
        let shape = format!("stopped={stopped} capture_failed={capture_failed}");
        let mut coordinator = coordinator();
        stage_two_pending_aggregates(&mut coordinator);
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.commit_terminal_disclosures_for_final(stopped, capture_failed);
        assert_eq!(
            driver.coordinator().registry().pending_aggregate_loss(),
            0,
            "the {shape} tail drains every pending aggregate"
        );
        let published = gaps(&mut driver);
        let settled: Vec<(String, String)> = published
            .into_iter()
            .filter(|(subject, _)| {
                subject == "semantic calls unrouted" || subject == "provider info"
            })
            .collect();
        assert_eq!(
            settled.len(),
            2,
            "the {shape} tail discloses both aggregates: {settled:?}"
        );
    }
}

/// The code half of a source line: anything past a `//`
/// comment never counts as a call site in the sweep below.
fn sweep_code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

/// The nearest enclosing function above a source line: the
/// first `fn` definition scanning upward, by name. Parses every
/// visibility form (shared helper); a fixed prefix list would
/// misattribute sites inside `pub(super)`/`pub(in …)` functions.
fn sweep_enclosing_fn(lines: &[&str], site: usize) -> String {
    crate::test_support::fn_prefix::enclosing_fn(lines, site).0
}

/// B3 helper: `stage_settled_aggregates` definition and call
/// sites over production chunks of the caller-registry split
/// closure. The definition check fails closed against a reader
/// that silently drops the defining file (zero calls would
/// otherwise pass without checking anything).
fn registry_staging_sites(
    chunks: &[crate::test_support::split_sources::Chunk],
) -> (Vec<String>, Vec<String>) {
    let mut defs = Vec::new();
    let mut calls = Vec::new();
    for chunk in chunks {
        for (index, line) in chunk.text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !code.contains("stage_settled_aggregates(") {
                continue;
            }
            let site = format!("{}:{}", chunk.file, index + 1);
            if crate::test_support::fn_prefix::fn_def_name(code)
                .is_some_and(|name| name == "stage_settled_aggregates")
            {
                defs.push(site);
            } else {
                calls.push(format!("{site}: {}", code.trim()));
            }
        }
    }
    (defs, calls)
}

/// Production items past the test-module opener at `tests_open`: a
/// `fn` definition at column zero, or a module not gated
/// `#[cfg(test)]` within 5 lines above (the A5/B2 shape). Empty
/// when the tail is tests only; callers panic on the first
/// violation exactly as the inline loop did.
fn tail_violations(lines: &[&str], tests_open: usize, what: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (offset, line) in lines.iter().enumerate().skip(tests_open) {
        if crate::test_support::fn_prefix::fn_def_name_col0(line).is_some() {
            out.push(format!("a production function follows {what}: {line}"));
        }
        if crate::test_support::fn_prefix::mod_def_name_col0(line).is_some() {
            let gated = (offset.saturating_sub(5)..offset)
                .any(|above| lines[above].trim() == "#[cfg(test)]");
            if !gated {
                out.push(format!("the tail module is test-gated: {line}"));
            }
        }
    }
    out
}

/// Restored B3 tail clauses (the a523a943a conversion kept the
/// staging checks but dropped these): the registry root keeps its
/// test-module declaration, and no top-level item follows it. The
/// production-chunks check cannot see past the marker, so B3 scans
/// the raw root chunk through this helper. Gated or not, a col0
/// `fn`/`mod` after the declaration reports, exactly as before.
fn registry_tail_violations(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let open = lines.iter().position(|line| {
        line.trim() == "pub(crate) mod tests {" || line.trim() == "pub(crate) mod tests;"
    });
    let Some(decl) = open else {
        out.push("the registry test module declaration is missing".to_string());
        return out;
    };
    for line in lines.iter().skip(decl + 1) {
        if crate::test_support::fn_prefix::fn_def_name_col0(line).is_some()
            || crate::test_support::fn_prefix::mod_def_name_col0(line).is_some()
        {
            out.push(format!(
                "no top-level item follows the registry test module: {line}"
            ));
        }
    }
    out
}

/// Killing fixture for B3: a staging call planted in a split
/// child must be found. The old root-only read never scanned
/// children, so it passed whatever they contained.
#[test]
fn registry_staging_funnel_catches_a_planted_child_call() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/discovery/caller_registry.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let root_text =
        "pub(crate) fn stage_settled_aggregates(&mut self) -> bool {\n    true\n}\nmod planted;\n";
    std::fs::write(&root, root_text).expect("root writes");
    let child = dir.path().join("src/discovery/caller_registry/planted.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(
            &child,
            "//! split-from: src/discovery/caller_registry.rs\nfn publish(&mut self) {\n    self.stage_settled_aggregates();\n}\n",
        )
        .expect("child writes");
    let chunks = crate::test_support::split_sources::production_chunks_at(
        dir.path(),
        "src/discovery/caller_registry.rs",
    )
    .expect("fixture graph validates");
    let (defs, calls) = registry_staging_sites(&chunks);
    assert_eq!(defs.len(), 1, "one staging definition: {defs:?}");
    assert_eq!(calls.len(), 1, "the planted child call is found: {calls:?}");
    assert!(calls[0].contains("planted.rs"), "call site: {calls:?}");
    // The old defect, demonstrated: the root file alone holds no
    // call, so a root-only read passes while the closure flags it.
    let root_calls: Vec<&str> = root_text
        .lines()
        .filter(|line| {
            line.contains("stage_settled_aggregates(")
                && !line.contains("fn stage_settled_aggregates")
        })
        .collect();
    assert!(
        root_calls.is_empty(),
        "root-only read must miss the planted child call"
    );
}

#[test]
fn a_process_that_ended_after_the_last_pass_is_retired_in_the_final_view() {
    // The run ends between two scan passes: only the final dispatcher can
    // still see that the process is gone.
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let mut coordinator = coordinator();
    let admit = |coordinator: &mut InventoryCoordinator<OsProcessSource>, pid| {
        coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, now_ns())
            .expect("a live process admits")
    };
    let ended = admit(&mut coordinator, child.id());
    let running = admit(&mut coordinator, std::process::id());
    child.kill().expect("kill sleep");
    child.wait().expect("reap sleep");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1, "the exit publishes once");
    let adapter = driver.coordinator().adapter();
    let ended = adapter.record(ended).expect("the ended caller's record");
    assert!(ended.retired, "{ended:?}");
    assert_eq!(
        ended.lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::Exited
    );
    let running = adapter.record(running).expect("the running caller's record");
    assert!(!running.retired, "{running:?}");
    // Nothing else ended: the next final dispatch commits nothing.
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.spies().commit_calls, 1);
}

#[test]
fn a_failed_identity_gap_commit_is_published_by_the_final_dispatcher() {
    // The identity gap commits ahead of the dispatcher. A stopped run
    // gives the dispatcher nothing else to commit, so the failed commit
    // must be made again or the report lacks the gap.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(crate::inspect_system::LiveIdentityChecks),
        ),
    ));
    let held = shared.lock().unwrap();
    fail_next_classic_commit_for_test("scripted identity commit failure");
    assert!(
        driver
            .snapshot_identity_summary_for_final(Some(&shared))
            .is_none()
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    drop(held);
    // Read what is published, without publishing here.
    let published = driver.coordinator().registry().gaps();
    assert!(
        published
            .iter()
            .any(|gap| gap.subject == crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT),
        "{published:?}"
    );
}
