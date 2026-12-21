
#[test]
fn held_wedged_live_publication_names_stall_and_abandon_on_stderr() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A lane whose live publication tripped the running
    // no-progress bound, or whose unfinished publication the hold
    // abandons, names it on stderr: the wedged publication stands
    // in front of the commit, so the staged gap cannot commit,
    // and the hold's warning is the user-visible name. One line
    // per trip: the hold runs once per lane and the trip latches
    // once in the machine, so the line never repeats per poll.
    // The expectations read the real formatter; the literals pin
    // its wording.
    assert_eq!(
        ClassicDriver::held_live_publication_line(Some(6), true).as_deref(),
        Some(
            "p11scope: live publication made no progress for 6 s; abandoned it, coverage is partial"
        ),
        "the formatter names the stall and the abandon"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(Some(6), false).as_deref(),
        Some(
            "p11scope: live publication made no progress for 6 s; the lane is held for exit, coverage is partial"
        ),
        "the formatter claims no abandon it did not run"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(None, true).as_deref(),
        Some("p11scope: abandoned the unfinished live publication, coverage is partial"),
        "the formatter names a bare abandon"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(None, false),
        None,
        "a quiet hold owes no line"
    );
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    // Clear the posed trip even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedAuditTrip;
    impl Drop for ClearPosedAuditTrip {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(
                None,
            );
        }
    }
    let _clear = ClearPosedAuditTrip;
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Substituted lanes carry no live machine to trip, so the
    // trip is posed (like the lane's `scripted_*` seams stage
    // machine behavior); the hold still reads it through the
    // production accessor. Posing the audit trip names nothing
    // through the finish accessor.
    crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(Some((
        1163,
        std::time::Duration::from_secs(6),
    )));
    let staged = scripted_lane()
        .joint_audit_no_progress_trip()
        .expect("the posed trip is observable");
    assert_eq!(staged.polls, 1163, "the posed poll count is observable");
    assert_eq!(
        staged.stalled,
        std::time::Duration::from_secs(6),
        "the posed stall duration is observable"
    );
    assert_eq!(
        scripted_lane().joint_finish_no_progress_trip(),
        None,
        "the audit pose stays out of the finish accessor"
    );
    // Trip plus a standing publication: the hold abandons it and
    // names both exactly once, before the stop line.
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the posed publication"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(Some(6), true).expect("a line is owed"),
            expected_stop_line(),
        ],
        "the hold names the wedge once, before the stop line"
    );
    // Trip with nothing standing: the hold names the stall
    // without claiming an abandon, exactly once. The coordinator
    // carries over: the first hold cleared its posed publication.
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(Some(6), false).expect("a line is owed"),
            expected_stop_line(),
        ],
        "a tripped hold without an abandon names only the stall"
    );
    // A bare abandon (no trip): the hold names what it cleared,
    // exactly once.
    crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
    assert_eq!(
        scripted_lane().joint_audit_no_progress_trip(),
        None,
        "clearing the pose records no trip"
    );
    coordinator.pose_pending_joint_publication_for_test();
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "wedged",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the posed publication"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(None, true).expect("a line is owed"),
            expected_stop_line(),
        ],
        "an abandoned hold without a trip names the abandon"
    );
    // Neither: the hold discloses only its stop line. The
    // coordinator carries over: the third hold cleared its pose.
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "quiet",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the quiet hold discloses only its stop line"
    );
}

#[test]
fn joint_stop_winding_without_live_session_names_unknown_counts() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A winding whose counts are unreadable (no live session left
    // to read) still discloses: a named gap says its
    // key-operation counts after the promotion began are unknown.
    // Never a silent hold, never an invented zero line.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = shell_lane_for_wind_down();
    assert!(!lane.is_live(), "the shell lane owns no session");
    lane.set_test_joint_machine(true);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the scripted begin keeps the winding lane"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "no invented zero line for unreadable counts"
    );
    let unknown: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "winding lane key-operation counts unknown")
        .collect();
    assert_eq!(unknown.len(), 1, "exactly one unknown-counts gap");
    assert_eq!(
        unknown[0].1,
        "stop held the winding lane with its counts unreadable; \
             its key-operation counts after the promotion began are unknown",
        "the gap names the unknown post-promotion counts"
    );
}

#[test]
fn legacy_stop_during_winding_warns_nothing_new() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A legacy winding disclosed at wind-down through the terminal
    // sequence; the stop holds it with its gap only and warns no
    // second stop line.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the wind-down discloses the legacy lane once"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "the stop warns no second line for a legacy winding"
    );
}

#[test]
fn joint_driver_wound_down_error_exits_retained() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "an Unproved detach abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert!(
        driver.joint_first_error.is_some(),
        "the first error is kept"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
    assert_eq!(polls.get(), 1, "a failed detach is never re-polled");
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint wound-down failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "exactly one wound-down gap: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("Unproved"),
        "the gap carries the detach text: {:?}",
        failures[0].1
    );
}

#[test]
fn joint_driver_commit_refusal_converts_within_one_hook() {
    use crate::inventory_semantics::SemanticRefusal;
    // Item 7 runs on the retained final lane: the winding always
    // begins or transfers, so no winding polls a commit. A
    // non-retryable commit refusal in NotBegun converts within one
    // hook (controller ruling E1, like the Poll path): the step
    // holds the lane and names the stop, keeping no run error,
    // instead of beginning or failing.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, false));
    driver.joint_commit_pending = true;
    driver.suspended = true;
    driver.on_tick();
    assert_eq!(driver.joint_begin_calls, 0, "a refused commit never begins");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "a non-retryable commit refusal abandons within one hook"
    );
    assert!(driver.semantic.is_none(), "the abandoned lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert!(
        driver.joint_first_error.is_none(),
        "a converted refusal keeps no run error"
    );
    assert_eq!(
        gaps(&mut driver)
            .into_iter()
            .filter(|gap| gap.0 == "semantic lane stopped")
            .count(),
        1,
        "the conversion discloses the stop once"
    );
    // B stays blocked behind an abandoned winding: a
    // dispositioned lane winds down into a held Abandoned finish
    // that gates B.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert!(winding.joint, "A carries a promotion finish");
        assert_eq!(
            winding.finish,
            JointFinishDriver::Abandoned,
            "the dispositioned wind-down abandons"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..2 {
            driver.on_tick();
        }
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "B waits behind the abandoned finish"
        );
        assert!(
            driver.lifecycle.is_idle(),
            "B prepares nothing behind the abandoned finish"
        );
    }
    // The retryable counter: ProviderStorage stays through 100
    // hooks and fails on the 101st; anything else fails at once.
    let mut retries = 0u16;
    for _ in 0..100 {
        assert!(
            note_commit_refusal_once(&mut retries, SemanticRefusal::ProviderStorage),
            "storage refusals retry through 100 hooks"
        );
    }
    assert!(
        !note_commit_refusal_once(&mut retries, SemanticRefusal::ProviderStorage),
        "the 101st storage refusal fails"
    );
    let mut retries = 0u16;
    assert!(
        !note_commit_refusal_once(&mut retries, SemanticRefusal::Unavailable),
        "a non-retryable refusal fails at once"
    );
}

#[test]
fn joint_polling_on_finished_lane_publishes_without_spinning() {
    // A finished lane in Polling has nothing left to poll: one
    // hook resumes at the wound-down phase instead of spinning
    // on a refusal the latch can never bound.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "a finished lane in Polling publishes at once"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        0,
        "no spin: the shortcut polls nothing"
    );
}

#[test]
fn winding_fresh_begin_arms_promotion_finish_with_joint_finish_not_begun() {
    // The item-9 gate needs no promotion conjunct: a fresh
    // wind-down begin arms the promotion flag while the driver
    // finish stays NotBegun (the begun state lives on the
    // winding), and the flag disarms only when the winding
    // retires — before any new lane seats.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let _ = install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::NotBegun,
        "the begun state lives on the winding, not the driver"
    );
    assert!(
        driver.semantic.is_none(),
        "the winding carries the lane while the flag is armed"
    );
}

#[test]
fn winding_transfer_keeps_promotion_finish_disarmed_and_resets_joint_finish() {
    // An in-flight seated finish transfers into the winding
    // without arming the promotion flag; the driver finish
    // resets to NotBegun.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let _ = install_promotion_for_wind_down(&mut driver);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        !driver.coordinator.promotion_finish(),
        "a transferred finish is not A's promotion finish"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::NotBegun,
        "the transfer resets the driver finish"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the winding keeps the in-flight state"
    );
}

#[test]
fn joint_final_finish_tick_runs_only_driver() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let lane_ticks = Rc::clone(&io.ticks);
    // In-flight through the scripted poll: the finish polls on
    // without latching while the item-9 gate holds.
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    assert!(
        !driver.coordinator.promotion_finish(),
        "the final finish runs outside any promotion"
    );
    queue_request(driver.display.as_mut().expect("display"));
    driver.semantic_staged = true;
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    let epoch = driver.coordinator.graph_inputs_epoch_for_test();
    let ticks_before = driver.display.as_ref().expect("display").account().ticks;
    for _ in 0..8 {
        driver.on_tick();
    }
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "an in-flight lane polls without latching"
    );
    assert_eq!(driver.joint_step_calls, 8, "every hook stepped the driver");
    assert_eq!(
        driver.display.as_ref().expect("display").account().ticks,
        ticks_before + 8,
        "every hook still ticked the display"
    );
    // The epoch pins "driver ticks never dirty the graph
    // inputs" as a tripwire, not as the gate killer: no
    // on_tick-reachable path bumps it (a full-path probe moves
    // takes and commits but leaves the epoch at 0), and the
    // contract's due scan / pending exec transition are
    // serviced only by the collection loop, so planting them
    // here would sit unserviced in both paths (R1.4 minor
    // ruling: fixture theater refused). The take and commit
    // spies below are the gate killers (mutant A).
    assert_eq!(
        driver.coordinator.graph_inputs_epoch_for_test(),
        epoch,
        "no hook moved the graph inputs"
    );
    assert_eq!(
        driver.take_promotion_work_calls, 0,
        "no hook took promotion work"
    );
    assert_eq!(
        driver.commit_calls, 0,
        "no hook attempted the staged commit"
    );
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Queued,
        "no hook took promotion work"
    );
    assert!(
        driver.lifecycle.is_idle(),
        "no hook ran the promotion service"
    );
    assert_eq!(lane_ticks.get(), 0, "no hook ticked the lane");
    assert!(
        driver.semantic_staged,
        "no hook committed the staged quantum"
    );
}

#[test]
fn joint_winding_empty_mint_then_mint_retries_and_retires() {
    // The first retire attempt after the handoff does not mint;
    // the retry retires A instead of abandoning it. The joined
    // retry never re-polls the wound-down: the session is gone,
    // so reaping again would fail closed and strand B.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    // The seal drains before the first retire poll, as in
    // production (a finished lane retains no frame past the take).
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "an empty mint holds A without abandoning it"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Published,
        "the held retry never abandons"
    );
    assert_eq!(polls.get(), 1, "the wind-down reaped once");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "joint wound-down failed"),
        "no wound-down failure on the held mint: {:?}",
        gaps(&mut driver)
    );
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the retry mint retires A");
    assert!(
        !driver.coordinator.promotion_finish(),
        "the flag clears only after A's retire"
    );
    assert_eq!(
        polls.get(),
        1,
        "the joined retry never re-polls the wound-down"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 1, "the retry mints once");
}

#[test]
fn promotion_join_and_retire_retains_the_decoder_total_for_the_tail() {
    // The healthy promotion path hands the live session away at
    // join and retires the domain: the join snapshots the posed
    // healthy zero while the drain still reads, so the tails
    // prove zero after retirement instead of unknown (codex fix2
    // residual).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    driver.semantic = Some(lane);
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The seal drains before the first retire poll, as in
    // production (a finished lane retains no frame past the take).
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .joined,
        "the first tick joins the promotion lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "the join retains the posed healthy zero"
    );
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the retry mint retires A");
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "retirement keeps the joined total for the tails"
    );
}

#[test]
fn promotion_not_ready_join_keeps_the_old_decoder_total() {
    // A promotion lane whose take is not ready (framed lane)
    // joins nothing and stores nothing: the older snapshot
    // stands while the posed readable total waits on the held
    // lane. The retry transfers and stores the new total only
    // after the take, and the joined shell reads unknown (the
    // take carried the posed total away, pinning the seam
    // separately from the Drop guard) (codex fix3 residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_decoder_malformed_for_test(Some(5));
    driver.semantic = Some(lane);
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The frame stays set: the first tick reaches the take but
    // the framed lane reports not-ready, so no join arms.
    driver.on_tick();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding");
        assert!(!winding.joined, "the not-ready take arms no join");
        let lane = winding.lane.as_ref().expect("the lane stays held");
        assert!(lane.is_finished(), "the lane stays finished");
        assert!(lane.has_joint_frame(), "the frame still holds the take");
        assert_eq!(
            lane.joint_decoder_malformed(),
            Some(5),
            "the posed total stays readable on the held lane"
        );
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        1,
        "the first tick reaches the take and its completion poll"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the not-ready join keeps the older snapshot"
    );
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding");
        assert!(winding.joined, "the retry transfers the session");
        assert_eq!(
            winding
                .lane
                .as_ref()
                .expect("the joined shell stays")
                .joint_decoder_malformed(),
            None,
            "the joined shell reads unknown past the take"
        );
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        2,
        "the retry runs the take path again"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(5),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn dropped_joined_winding_lane_keeps_the_decoder_total_for_the_tail() {
    // A promotion lane that joined but still awaits its mint at
    // driver drop: the join snapshot stands, and the drop must
    // not overwrite it with the shell's unknown (the take
    // cleared the posed total, as production loses its live
    // drain). Codex fix2 residual.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        lane.set_scripted_decoder_malformed_for_test(Some(4));
        driver.semantic = Some(lane);
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .lane
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_tick();
        assert!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .joined,
            "the tick joins but the empty mint holds retirement"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "retirement stays pending without a mint"
        );
    }
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(4),
        "the drop keeps the join snapshot instead of the shell unknown"
    );
}
