
#[test]
fn wind_down_cancel_returns_promptly_and_retains_pending_cleanup() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let submits = Rc::clone(&io.submits);
    let polls = Rc::clone(&io.polls);
    let completes = Rc::clone(&io.completes);
    let threads = Rc::clone(&io.threads);
    driver.seat_mut().install(wind_down_lane(io));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(driver.coordinator_mut(), domain);
    let start = Instant::now();
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "cancel returns within its tick budget: {:?}",
        start.elapsed()
    );
    assert_eq!(
        driver.display().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert_eq!(driver.retiring_domain(), Some(domain));
    {
        let winding = driver.selected().winding()
            .expect("the pending lane winds down in place");
        assert!(!winding.joint(), "a legacy wind-down carries no finish");
        assert_eq!(
            winding.seat().lane().expect("lane").domain(),
            domain,
            "the same lane winds down"
        );
    }
    // B queues while A winds down: preparation must wait for A.
    queue_request(driver.display_mut().expect("display"));
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.set_completion_source(Box::new(source));
    for _ in 0..3 {
        let start = Instant::now();
        driver.on_tick();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "every pending tick returns within budget: {:?}",
            start.elapsed()
        );
    }
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "selected lane native cleanup failed"),
        "no failure gap while the cleanup pends: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        0,
        "no mint while the detach pends"
    );
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "no retire while the detach pends"
    );
    assert_eq!(
        driver.display().expect("display").promotion_state(),
        PromotionState::Queued,
        "B waits while A winds down"
    );
    assert!(
        driver.selected().is_idle(),
        "B prepares nothing while A winds down"
    );
    assert!(
        driver.seat().is_empty(),
        "B installs nothing while A winds down"
    );
    assert_eq!(submits.get(), 1, "the cleanup submits once");
    assert!(polls.get() >= 3, "every tick reaps without joining");
    {
        // The reaps run on the tick thread with no hop; the
        // spy itself is proved faithful on a worker thread by
        // `wind_down_io_threads_spy_records_the_polling_thread`.
        // Running full ticks on a worker thread needs the
        // driver (Rc spies, `Box<dyn LaneTestIo>`) to turn
        // Send — refused as fixture churn for this minor
        // (R1.4 minor ruling).
        let threads = threads.borrow();
        assert!(
            threads.len() >= 3 && threads.iter().all(|id| *id == threads[0]),
            "the same worker thread reaps every poll"
        );
        assert_eq!(
            threads[0],
            std::thread::current().id(),
            "the reaps run on the tick thread"
        );
    }
    release_gate(&gate);
    driver.on_tick();
    assert_eq!(completes.get(), 1, "one joined receipt");
    assert_eq!(driver.retiring_domain(), None, "one retire after the join");
    // The retired domain refuses through the audited path.
    driver
        .coordinator_mut()
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
    // B's request is processed only after A retires (refused: the
    // bare coordinator holds no manifest permission; installing B
    // needs native preparation, which the privileged loop covers).
    assert_eq!(
        driver.display().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
        "B is taken once A retired"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "selected promotion refused"),
        "B's refusal records honestly: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn wind_down_real_cleanup_stays_pending_without_failure_gap() {
    // Sustained pending cleanup: many ticks hold without a gap,
    // then the release joins and retires exactly once.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let polls = Rc::clone(&io.polls);
        let completes = Rc::clone(&io.completes);
        driver.seat_mut().install(wind_down_lane(io));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(driver.coordinator_mut(), domain);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.set_completion_source(Box::new(source));
        for _ in 0..10 {
            let start = Instant::now();
            driver.on_tick();
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "every pending tick returns within budget: {:?}",
                start.elapsed()
            );
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the cleanup stays pending"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            0,
            "no mint while pending"
        );
        assert_eq!(submits.get(), 1, "one submit across sustained polls");
        assert_eq!(polls.get(), 10, "every tick reaps");
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "selected lane native cleanup failed"),
            "no failure gap across sustained pending: {:?}",
            gaps(&mut driver)
        );
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(completes.get(), 1, "one joined receipt");
        assert_eq!(driver.retiring_domain(), None, "one retire after the join");
    }
    // Genuine-Err twin: a truly failed detach reports one gap,
    // stays Unproved with its owner kept, and still retires the
    // namespace through the legacy downstream.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.seat_mut().install(wind_down_lane(io));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(driver.coordinator_mut(), domain);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.set_completion_source(Box::new(source));
    driver.on_tick();
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected lane native cleanup failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "exactly one failure gap: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("Unproved"),
        "the gap carries the detach error text: {:?}",
        failures[0].1
    );
    assert_eq!(polls.get(), 1, "a failed detach is never re-polled");
    assert_eq!(drops.get(), 0, "the failed owner is kept, never dropped");
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the namespace still retires through the legacy downstream"
    );
    driver
        .coordinator_mut()
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn joint_stop_latches_without_blocking_terminal_sequence() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.quiescent = false;
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.seat_mut().install(joint_lane(io, false));
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.set_completion_source(Box::new(source));
    let start = Instant::now();
    driver.on_stop_requested();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "the Joint stop latches without blocking: {elapsed:?}"
    );
    assert_eq!(
        driver.spies().terminal_seq_calls, 0,
        "the blocking terminal sequence never runs for Joint lanes"
    );
    assert_eq!(driver.spies().joint_begin_calls, 1, "the finish begins once");
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "a begin refusal abandons through the finite stop"
    );
    assert!(driver.seat().is_empty(), "the abandoned lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "joint finish abandoned for exit"),
        "the abandon records honestly: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        0,
        "no mint on the finite stop"
    );
    // A second stop never re-begins.
    driver.on_stop_requested();
    assert_eq!(driver.spies().joint_begin_calls, 1, "the finish begins once");
    assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
}

#[test]
fn joint_lane_stopped_polls_finish_then_wound_down() {
    // Begin-once through the post-retirement hook.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
        driver.on_lane_stopped();
        assert_eq!(driver.spies().joint_begin_calls, 1, "the hook begins once");
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Published,
            "a finished lane resumes at the wound-down phase"
        );
        driver.on_lane_stopped();
        assert_eq!(driver.spies().joint_begin_calls, 1, "a second hook never re-begins");
    }
    // Polling polls the finish: the attempt latches, the state stays.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        driver.on_lane_stopped();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Polling,
            "one poll stays polling"
        );
        assert!(
            driver
                .seat()
                .lane()
                .expect("lane")
                .joint_finish_disposition_required(),
            "the step polled the finish"
        );
    }
    // Published polls only the wound-down: the detach reaps.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, gate) = WindDownIo::gated();
        let polls = Rc::clone(&io.polls);
        driver.seat_mut().install(joint_lane(io, true));
        driver.seat_mut().set_finish(JointFinishDriver::Published);
        driver.on_lane_stopped();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Published,
            "a pending detach stays published"
        );
        assert_eq!(polls.get(), 1, "the step reaped the detach");
        assert_eq!(driver.spies().joint_step_calls, 1, "the hook stepped once");
        // The joined detach completes the final lane.
        release_gate(&gate);
        // The seal drains before the completion, as in production.
        driver
            .seat_mut()
            .lane_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_lane_stopped();
        assert!(driver.seat().is_empty(), "the wound-down lane completes");
    }
    // Published implies finished: an unfinished lane fails closed
    // through the wound-down poll (a finish poll would have
    // latched and stayed, so the divergence proves which poll ran).
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        driver.seat_mut().install(joint_lane(io, false));
        driver.seat_mut().set_finish(JointFinishDriver::Published);
        driver.on_lane_stopped();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "an unfinished Published lane abandons through the wound-down poll"
        );
        assert!(driver.seat().is_empty(), "the lane is held");
        assert_eq!(drops.get(), 0, "held means never dropped");
        assert!(
            driver.joint_first_error().get().is_some(),
            "the first error is kept"
        );
    }
}

#[test]
fn joint_driver_after_published_polls_only_wound_down() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    driver.seat_mut().install(joint_lane(io, true));
    driver.seat_mut().set_finish(JointFinishDriver::Published);
    queue_request(driver.display_mut().expect("display"));
    let ticks_before = driver.display().expect("display").account().ticks;
    for _ in 0..8 {
        driver.on_tick();
    }
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "a pending detach never triggers the finite stop"
    );
    assert_eq!(polls.get(), 8, "every hook reaped the detach");
    assert_eq!(driver.spies().joint_step_calls, 8, "every hook stepped once");
    assert_eq!(
        driver.display().expect("display").account().ticks,
        ticks_before + 8,
        "every hook still ticked the display"
    );
    assert_eq!(
        driver.display().expect("display").promotion_state(),
        PromotionState::Queued,
        "no hook took promotion work"
    );
    assert!(
        driver.selected().is_idle(),
        "the finite stop never triggered"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane")
            .finish_poll_calls_for_test(),
        0,
        "5a: no hook polled the finish past Published"
    );
    release_gate(&gate);
    // The seal drains before the completion, as in production.
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        driver.seat().is_empty(),
        "the joined detach completes the lane"
    );
}

#[test]
fn joint_driver_disposition_required_triggers_finite_stop() {
    use crate::inventory_semantics::SemanticRefusal;
    for reason in [
        SemanticRefusal::Unavailable,
        SemanticRefusal::ProviderStorage,
    ] {
        // The Q-mismatch twin latches Unavailable, the
        // storage-bound twin ProviderStorage; both abandon.
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = joint_lane(io, false);
        lane.note_joint_finish_failure(reason);
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.set_completion_source(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "a dispositioned Polling abandons: {reason:?}"
        );
        assert!(driver.seat().is_empty(), "the lane is held: {reason:?}");
        assert_eq!(drops.get(), 0, "held means never dropped: {reason:?}");
        assert!(
            driver.joint_first_error().get().is_some(),
            "the first error is kept: {reason:?}"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            0,
            "no mint on abandon: {reason:?}"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "the abandon records honestly ({reason:?}): {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn joint_begin_ok_reaches_polling_without_latch() {
    // The begin-Ok arm runs unprivileged through the scripted
    // begin: a begun finish polls, latches nothing and keeps
    // its lane. A begin that never reaches Polling fails here.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.seat_mut().install(lane);
    driver.on_stop_requested();
    assert_eq!(driver.spies().joint_begin_calls, 1, "the finish begins once");
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    assert!(driver.seat().is_taken(), "the begun lane is kept");
    assert!(
        !driver
            .seat()
            .lane()
            .expect("lane")
            .joint_finish_disposition_required(),
        "begin Ok latches nothing"
    );
}

#[test]
fn joint_poll_published_reaches_published_and_counts_once() {
    // The Polling-to-Published arm runs unprivileged through the
    // scripted poll: one poll publishes, and the lane counts
    // exactly that call. A poll that never publishes fails here.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.on_tick();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "poll Published reaches Published"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane")
            .finish_poll_calls_for_test(),
        1,
        "the poll ran once through the lane"
    );
}

#[test]
fn settle_joint_finish_completes_multi_poll_finish() {
    // man-1 Cause 2: a begun finish needing two polls (Pending
    // then Published, the live shape) must reach Published: the
    // classic stop path runs no post-loop hooks, so the
    // pre-retirement settle drives every step itself.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.settle_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "the settle drives every scripted poll to Published"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane")
            .finish_poll_calls_for_test(),
        2,
        "both polls ran through the lane"
    );
}

fn retained_at_lane_stopped(
    driver: &mut ClassicDriver<'_>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    use crate::inventory_capture::{RetainedPass, RetainedTerminalPhase, ZeroPassCause};
    let mut outcome = super::tests::retain_with_cause(driver, ZeroPassCause::OperatorStop, None);
    outcome
        .retained
        .as_mut()
        .expect("Finish keeps the run")
        .pass = RetainedPass::Terminal {
        phase: RetainedTerminalPhase::LaneStopped,
    };
    outcome
}

fn poll_one_retained_action(
    driver: &mut ClassicDriver<'_>,
    outcome: crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let (run, error) = super::tests::retained_run_of(outcome);
    let stop = || false;
    let clock = super::tests::consume_clock(&stop);
    let _clock = crate::clock::posed::pose();
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1,
        deadline: crate::clock::now() + Duration::from_millis(10),
    };
    poll_retained_classic(driver, run, error, &clock, &mut budget, &mut |_, _| Ok(()))
}

#[test]
fn retained_final_commit_keeps_polling_original_finish() {
    // The native stop has completed, but Detailed Finish needs more
    // than the one poll allowed by on_lane_stopped. The real retained
    // pump must keep the same terminal owner instead of polling Running
    // on a Session which stop has already gated.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    // A real machine with Finish owns an outstanding request. Leave
    // poll_joint_commit unscripted: a wrong running poll really refuses
    // at its Session boundary, rather than receiving a fabricated Err.
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.seat_mut().install(lane);
    driver.on_stop_requested();
    assert_eq!(driver.seat().finish(), JointFinishDriver::Polling);
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver
            .seat()
            .lane()
            .unwrap()
            .finish_poll_calls_for_test(),
        1,
        "LaneStopped spends one bounded Finish poll"
    );
    let mut outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.spies().joint_commit_polls, 0,
        "FinalCommit never polls Running"
    );
    assert_eq!(driver.seat().finish(), JointFinishDriver::Polling);
    assert_eq!(driver.spies().commit_calls, 0, "no broad commit overtakes Finish");
    assert!(outcome.retained.is_some(), "the original run stays owned");
    for _ in 0..3 {
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(
        driver
            .seat()
            .lane()
            .unwrap()
            .finish_poll_calls_for_test()
            > 1,
        "the same lane receives subsequent Finish polls"
    );
    assert_eq!(driver.spies().joint_commit_polls, 0);
    assert_eq!(driver.spies().commit_calls, 0);
    assert_eq!(drops.get(), 0, "pending Finish retains the original I/O");
    assert!(driver.joint_first_error().get().is_none());
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "normal terminal waiting must not become a running-lane failure"
    );
}

#[test]
fn retained_final_commit_waits_for_published_detach_handoff() {
    // Published is not publication_pending(), yet its actual detach
    // still owns the Session. FinalCommit must wait for that join too.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (mut io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, true);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    driver.on_stop_requested();
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(driver.seat().finish(), JointFinishDriver::Published);
    assert!(
        !driver.publication_pending(),
        "publication alone is complete"
    );
    let mut outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.spies().joint_commit_polls, 0,
        "a published Finish never polls Running"
    );
    for _ in 0..3 {
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(polls.get() > 0, "the actual detach remains pending");
    assert_eq!(driver.spies().commit_calls, 0, "no commit overtakes the detach");
    assert_eq!(drops.get(), 0);
    assert!(driver.seat().is_taken());
    assert!(outcome.retained.is_some());

    release_gate(&gate);
    driver
        .seat_mut()
        .lane_mut()
        .unwrap()
        .set_test_joint_frame(false);
    for _ in 0..12 {
        if outcome.retained.is_none() {
            break;
        }
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(
        outcome.retained.is_none(),
        "joined handoff completes the run"
    );
    assert!(outcome.error.is_none());
    assert!(
        driver.seat().is_empty(),
        "only the joined take releases the lane"
    );
    assert_eq!(drops.get(), 1, "the original I/O releases once");
    assert_eq!(driver.spies().joint_commit_polls, 0);
    assert_eq!(
        driver.spies().commit_calls, 1,
        "the final broad commit follows handoff"
    );
    assert!(driver.joint_first_error().get().is_none());
}

#[test]
fn retained_finished_modes_keep_frame_and_detach_ownership() {
    // A completed machine can still owe a native detach. Separately,
    // deliberate held-frame fixtures (with or without a machine seam)
    // must stay owned even after their detach completes. Never repair a
    // healthy consumer by weakening either of those terminal gates.
    for (machine, held_frame) in [(true, false), (true, true), (false, true)] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (mut io, gate) = if held_frame {
            (WindDownIo::completing(), None)
        } else {
            let (io, gate) = WindDownIo::gated();
            (io, Some(gate))
        };
        let polls = Rc::clone(&io.polls);
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = if held_frame {
            joint_lane(io, true)
        } else {
            completed_joint_lane(io)
        };
        lane.set_test_joint_machine(machine);
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let mut outcome = retained_at_lane_stopped(&mut driver);
        for _ in 0..8 {
            outcome = poll_one_retained_action(&mut driver, outcome);
        }
        assert!(outcome.retained.is_some(), "the original run stays owned");
        assert!(driver.seat().is_taken());
        assert_eq!(driver.seat().finish(), JointFinishDriver::Published);
        assert!(!driver.publication_pending());
        assert!(polls.get() > 0, "the actual detach has been polled");
        assert_eq!(drops.get(), 0);
        assert_eq!(driver.spies().joint_commit_polls, 0);
        assert_eq!(driver.spies().commit_calls, 0);
        assert!(driver.joint_first_error().get().is_none());

        if held_frame {
            // This negative has no frame-completion proof. Only the
            // existing typed abandon can finish it, with an error and
            // the original owner held, rather than a joined handoff.
            driver.escalate_joint_finish("owned held-frame disposition");
        } else {
            // The frame is already gone; release only this test's
            // original detach gate and let the real take verify it.
            release_gate(gate.as_ref().unwrap());
        }
        let stop = || false;
        let clock = super::tests::consume_clock(&stop);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(driver.seat().is_empty());
        if held_frame {
            assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
            assert!(
                error
                    .unwrap()
                    .to_string()
                    .contains("owned held-frame disposition")
            );
            assert_eq!(
                drops.get(),
                0,
                "an abandoned frame never releases its owner"
            );
        } else {
            assert_eq!(driver.seat().finish(), JointFinishDriver::Published);
            assert!(error.is_none());
            assert_eq!(drops.get(), 1, "joined handoff releases the original owner");
        }
    }
}

#[test]
fn retained_final_commit_second_signal_preserves_first_error() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.seat_mut().install(lane);
    driver.on_stop_requested();
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    driver.joint_first_error_mut().pose("the earlier terminal failure");
    driver.stop_mut().set_second_signal(Some(&|| true));
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.spies().joint_commit_polls, 0,
        "second stop never polls Running"
    );
    assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
    assert!(
        driver.seat().is_empty(),
        "second stop holds the original lane"
    );
    assert_eq!(polls.get(), 0, "the held Session never joins");
    assert_eq!(drops.get(), 0, "the held Session never drops");
    let stop = || false;
    let clock = super::tests::consume_clock(&stop);
    let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        error
            .unwrap()
            .to_string()
            .contains("the earlier terminal failure"),
        "terminal completion keeps the first failure nonzero"
    );
    assert!(gaps(&mut driver).iter().any(|gap| {
        gap.0 == "joint finish held for exit" && gap.1 == "second stop during joint finish"
    }));
}
