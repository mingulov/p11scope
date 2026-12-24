
    /// J9/J11 × sink_failure (U E): the sink failure is really
    /// applied — the begin refuses with the storage error and latches
    /// it — then the stop abandons with the first error kept.
    fn sink_disp_body(scene: Scene, event: JointEvent) {
        use crate::inventory_semantics::SemanticRefusal;
        assert!(matches!(event, JointEvent::SinkFailure));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        if state == JointState::J11 {
            driver
                .coordinator
                .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
        }
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_begin_for_test(Some(Err(SemanticRefusal::ProviderStorage)));
        driver.seat.install(lane);
        driver.on_stop_requested();
        assert_eq!(
            driver.seat.finish(),
            JointFinishDriver::Abandoned,
            "U: the sink failure abandons"
        );
        assert!(driver.seat.is_empty(), "U: the lane is held");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
    }

    /// J10 × cancel (O): a re-cancel during A's in-flight promotion
    /// finish is a no-op; the finish is kept, never re-begun, never
    /// completed, never abandoned. (A cancel cannot reach a preset
    /// in-flight final finish through ticks: item 9 gates those hooks,
    /// so the in-flight promotion finish is the coherent reading.)
    fn cancel_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "A's finish begins once");
        assert!(
            driver.coordinator.promotion_finish(),
            "A's promotion finish holds its flag"
        );
        // In-flight through the scripted begin: the finish polls on.
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .seat.finish(),
            JointFinishDriver::Polling,
            "the scripted begin reaches Polling"
        );
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        assert_eq!(
            driver
                .display
                .as_mut()
                .expect("display")
                .cancel_promotion_for_test(),
            crate::inventory_promotion::PromotionCancel::NothingToCancel,
            "the re-cancel during the wind-down is a no-op"
        );
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "O: the lane is kept, never completed"
        );
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .seat.finish(),
            JointFinishDriver::Polling,
            "O-only: never abandoned"
        );
        assert_eq!(driver.joint_begin_calls, 1, "never re-begun");
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "O-only: no mint");
        // The transfer arm: a wind-down that meets an in-flight finish
        // moves its state into the winding untouched (called directly:
        // item 9 would gate its ticks, so this arm is begin-once safety,
        // not tick flow).
        {
            let mut coordinator2 = super::coordinator();
            let headless2 = super::headless_display();
            let mut driver2 = super::driver_with_display(&mut coordinator2, headless2.display);
            let _ = seat_state_lane(&mut driver2, state);
            driver2.seat.set_finish(JointFinishDriver::Polling);
            install_promotion_for_wind_down(&mut driver2);
            driver2.wind_down_installed_promotion(PromotionEnd::Cancelled);
            assert_eq!(driver2.joint_begin_calls, 0, "the transfer never re-begins");
            assert_eq!(
                driver2
                    .retiring
                    .as_ref()
                    .expect("retiring")
                    .winding
                    .as_ref()
                    .expect("winding")
                    .seat.finish(),
                JointFinishDriver::Polling,
                "the in-flight state transfers into the winding"
            );
            assert_eq!(
                driver2.seat.finish(),
                JointFinishDriver::NotBegun,
                "the driver state resets for full ticks"
            );
            assert!(
                !driver2.coordinator.promotion_finish(),
                "the transfer preserves the flag"
            );
        }
    }

    /// J10 × promote (O B): the in-flight finish is kept while B waits.
    fn promote_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "A's finish begins once");
        // In-flight through the scripted begin: the finish polls on.
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .seat.finish(),
            JointFinishDriver::Polling,
            "the scripted begin reaches Polling"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "O: the lane is kept, never completed"
        );
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .seat.finish(),
            JointFinishDriver::Polling,
            "O-only: never abandoned"
        );
        assert_eq!(driver.joint_begin_calls, 1, "never re-begun");
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert_b_untouched(&mut driver);
        assert!(
            driver.seat.is_empty(),
            "B installs nothing while A winds down (B)"
        );
    }

    /// J10 × held_install (O H): the stop keeps the in-flight finish
    /// and reclaims once with RunStopped.
    fn heldinstall_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        driver.seat.set_finish(JointFinishDriver::Polling);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_begin_calls, 0,
            "an in-flight finish never re-begins"
        );
        assert_eq!(
            driver.seat.finish(),
            JointFinishDriver::Polling,
            "O: the in-flight finish stays polling"
        );
        assert!(
            driver
                .seat
                .lane()
                .is_some_and(|lane| lane.domain() == seat.domain),
            "O: the lane is kept"
        );
        assert_eq!(seat.drops.get(), 0, "O: held means kept");
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert_reclaim_settled(&mut driver);
    }

    /// J10 × sigint2 (O T): the second stop holds the in-flight
    /// finish: no join, no mint, no abandon on a finished lane.
    fn sigint2_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        driver.seat.set_finish(JointFinishDriver::Polling);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_begin_calls, 0,
            "an in-flight finish never re-begins"
        );
        assert_eq!(
            driver.seat.finish(),
            JointFinishDriver::Polling,
            "the first stop keeps polling"
        );
        driver.on_stop_requested();
        assert_eq!(
            driver.seat.finish(),
            JointFinishDriver::Abandoned,
            "the second stop takes the typed exit"
        );
        assert!(driver.seat.is_empty(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(seat.polls.get(), 0, "T: the detach is never reaped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish held for exit"),
            "T: the typed exit records honestly: {:?}",
            gaps(&mut driver)
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }

    /// J0–J11 × replace_foreign (X O): a foreign proof for a live
    /// winding holds with the completion retained unchanged; the lane
    /// is kept. The retire poll runs post-publish, where no latch is
    /// consulted, so all twelve states share this body.
    fn replace_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::ReplaceForeign));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
                | JointState::J9
                | JointState::J10
                | JointState::J11
        ));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        // The retire poll runs post-publish: finish the lane through the
        // real stop. J9/J11 keep their latch: Published never consults
        // it, which the absent abandon gap pins.
        let mut lane = driver.seat.unseat().expect("lane");
        if !lane.is_finished() {
            let _ = lane.finish_semantic_stop();
        }
        driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .seat.set_finish(JointFinishDriver::Published);
        set_winding_frame(&mut driver, false);
        let foreign = NativeDomainId::try_mint().expect("a foreign domain");
        assert_ne!(foreign, seat.domain, "the proof names another domain");
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "a foreign proof holds the live winding"
        );
        driver.on_tick();
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "X: the completion is retained unchanged, never re-polled"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "the winding still holds"
        );
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "Published never consults the latch: {:?}",
            gaps(&mut driver)
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "selected promotion completion failed")
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "exactly one foreign-proof gap: {:?}",
            gaps(&mut driver)
        );
        assert!(
            failures[0].1.contains("foreign"),
            "the gap names the foreign proof: {:?}",
            failures[0].1
        );
    }

    /// J16 × retire_own (ok once, then X): the drained retire succeeds
    /// once; a later foreign proof for a live winding holds with its
    /// proof retained unchanged.
    fn retire_own_16_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::RetireOwn));
        assert!(matches!(scene.state, JointState::J16));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        // The retire event applies post-publish with the frame drained.
        let lane = driver.seat.unseat().expect("lane");
        driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
        {
            let winding = driver
                .retiring
                .as_mut()
                .expect("retiring")
                .winding
                .as_mut()
                .expect("winding");
            winding.seat.set_finish(JointFinishDriver::Published);
        }
        set_winding_frame(&mut driver, false);
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(seat.domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "the drained retire succeeds"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "ok once: one poll, one retire"
        );
        driver.coordinator.stage_semantic_batch(
            crate::inventory_semantics::SemanticBatch::scripted(seat.domain, Vec::new(), 9),
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
            "the retired domain stays refused: {:?}",
            gaps(&mut driver)
        );
        // Then X: a foreign proof for another live winding holds with
        // its proof retained unchanged.
        let io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        let mut lane = joint_lane(io, true);
        // The kept-lane spy watches the shell, not the I/O: the
        // take releases the substituted I/O while keeping the shell.
        lane.set_drop_spy_for_test(Rc::clone(&drops));
        lane.set_test_joint_frame(false);
        let domain = lane.domain();
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        driver.retiring = Some(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .seat.set_finish(JointFinishDriver::Published);
        let foreign = NativeDomainId::try_mint().expect("a foreign domain");
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        driver.on_tick();
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "X: the completion is retained unchanged, never re-polled"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "then X: the live winding holds"
        );
        assert_eq!(drops.get(), 0, "the winding lane is kept");
    }

    use super::super::tests::{consume_clock, retain_with_cause, retained_run_of};
    use crate::inventory_capture::{
        ClassicOutcome, FacadeLane, Publish, RetainedBlock, RetainedClassicRun, ZeroPassCause,
    };

    /// Retain a J12/J13 publication scene through the real loop: the
    /// caller seats the lane, then the pending commit flag (or a
    /// polling finish for cells whose codes exclude U) suspends before
    /// any collection. J13 adds the retention error of the failed
    /// publication. Returns the retained run beside its error after
    /// pinning the suspension gate (G).
    fn retain_publication(
        driver: &mut ClassicDriver<'_>,
        state: JointState,
        event: JointEvent,
        via_flag: bool,
    ) -> (RetainedClassicRun<FacadeLane>, Option<anyhow::Error>) {
        if via_flag {
            driver.seat.set_commit_pending(true);
        } else {
            driver.seat.set_finish(JointFinishDriver::Polling);
        }
        let cause = if event == JointEvent::Deadline {
            ZeroPassCause::Deadline
        } else {
            ZeroPassCause::OperatorStop
        };
        let initial =
            (state == JointState::J13).then(|| anyhow::anyhow!("the publication failure"));
        let outcome = retain_with_cause(driver, cause, initial);
        assert!(driver.suspended, "G: retention suspends the driver");
        assert_eq!(
            driver.terminal_seq_calls, 0,
            "G: the gate runs no terminal I/O"
        );
        assert_eq!(driver.joint_begin_calls, 0, "G: the gate begins nothing");
        assert_eq!(driver.joint_step_calls, 0, "G: the gate steps nothing");
        assert_eq!(driver.joint_commit_polls, 0, "G: the gate polls nothing");
        assert_eq!(driver.commit_calls, 0, "G: the gate commits nothing");
        retained_run_of(outcome)
    }

    /// Rebuild a consumable outcome from a retained run and its error.
    /// The publication scene owes its publication row: without a live
    /// lane the real loop retains no block, so the test plants the owed
    /// Publication the live closer would carry.
    fn consumable(
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
    ) -> ClassicOutcome<FacadeLane> {
        let mut run = run;
        run.block = Some(RetainedBlock::Publication);
        ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        }
    }

    /// J12/J13 × stop, deadline: J12 (O P G, N after publish) records
    /// its cause once and runs the wound-down chain after the pending
    /// commit publishes; J13 (O E P, then U) keeps its first error and
    /// takes the finite stop through the refused commit.
    fn stopdead_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Stop | JointEvent::Deadline));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let polls = Rc::clone(&io.polls);
        driver.seat.install(joint_lane(io, state == JointState::J12));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        let cause = if event == JointEvent::Deadline {
            ZeroPassCause::Deadline
        } else {
            ZeroPassCause::OperatorStop
        };
        assert_eq!(
            run.stop_cause,
            Some(cause),
            "the run records the event cause"
        );
        assert!(driver.seat.is_taken(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(driver.commit_calls, 0, "P: nothing attempted yet");
        if state == JointState::J13 {
            {
                let error = error.as_ref().expect("J13 retains its failure");
                assert!(
                    format!("{error:#}").contains("the publication failure"),
                    "E: the failed publication keeps its error: {error:#}"
                );
            }
            // The failed commit's poll refuses; the finite stop takes it.
            let stop = Cell::new(false);
            let stop_now = || stop.get();
            let clock = consume_clock(&stop_now);
            let (_, error, _) =
                driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
            assert_eq!(
                driver.seat.finish(),
                JointFinishDriver::Abandoned,
                "U: the refused commit takes the finite stop"
            );
            assert!(driver.seat.is_empty(), "U: the lane is held");
            assert_eq!(drops.get(), 0, "O: held means never dropped");
            assert_eq!(polls.get(), 0, "U: the abandon never joins");
            let error = error.expect("U: the finite stop exits with an error");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the finite stop: {error:#}"
            );
            assert_eq!(
                driver.commit_calls, 1,
                "P: the abandon commits once; the error run stays markerless"
            );
            // A running-commit refusal converts without abandoning: no
            // finish was begun, so nothing abandons, and the conversion
            // discloses the stop once.
            let abandons: Vec<(String, String)> = gaps(&mut driver)
                .into_iter()
                .filter(|(subject, _)| subject == "joint finish abandoned for exit")
                .collect();
            assert_eq!(
                abandons.len(),
                0,
                "U: no finish was begun, so nothing abandons: {:?}",
                gaps(&mut driver)
            );
            let stops: Vec<(String, String)> = gaps(&mut driver)
                .into_iter()
                .filter(|(subject, _)| subject == "semantic lane stopped")
                .collect();
            assert_eq!(stops.len(), 1, "U: the conversion discloses the stop once");
            return;
        }
        assert!(error.is_none(), "J12 retains no error");
        // The pending commit publishes; the wound-down chain runs after.
        driver.seat.set_commit_pending(false);
        // The seal drains before the completion, as in production.
        driver
            .seat
            .lane_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        // A stop clock during the drain: the recorded cause survives it.
        let stop = Cell::new(true);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
        assert!(error.is_none(), "no error on the publish path");
        let zero = zero_pass.expect("zero passes report once");
        assert_eq!(
            zero.cause, cause,
            "the recorded cause reaches presentation once"
        );
        assert_eq!(driver.joint_begin_calls, 1, "N: the finish begins once");
        assert!(polls.get() >= 1, "N: the detach reaps: {}", polls.get());
        assert!(
            driver.seat.is_empty(),
            "N: the wound-down lane completes"
        );
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert!(
            driver.joint_first_error.is_none(),
            "no error on the publish path"
        );
        assert_eq!(
            driver.commit_calls, 1,
            "P: the delivered stop commits once; the substituted resolve stages nothing"
        );
    }

    /// J12/J13 × cancel (O P / O E): the cancel parks but never winds
    /// down while suspended: the install waits, the lane is kept, and
    /// nothing commits or begins.
    fn cancel_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        // In-flight through the scripted poll: the finish polls on
        // without latching while the cancel waits.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.seat.install(lane);
        let (_, error) = retain_publication(&mut driver, state, event, false);
        install_promotion_for_wind_down(&mut driver);
        for _ in 0..8 {
            driver.on_tick();
        }
        assert!(
            driver.installed_promotion.is_some(),
            "the install waits while suspended"
        );
        assert!(
            driver.retiring.is_none(),
            "no wind-down starts while suspended"
        );
        assert!(driver.seat.is_taken(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(
            driver.seat.finish(),
            JointFinishDriver::Polling,
            "no latch, no finite stop"
        );
        assert_eq!(driver.joint_begin_calls, 0, "P: nothing begins");
        assert_eq!(driver.commit_calls, 0, "P: nothing commits");
        assert!(driver.joint_first_error.is_none(), "no error is invented");
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
    }

    /// J12/J13 × promote (O P B / O E B): the queued request waits
    /// untouched while suspended; the lane is kept and nothing commits.
    fn promote_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        // In-flight through the scripted poll: the finish polls on
        // without latching while B waits.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.seat.install(lane);
        let (_, error) = retain_publication(&mut driver, state, event, false);
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..8 {
            driver.on_tick();
        }
        assert_b_untouched(&mut driver);
        assert!(driver.seat.is_taken(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(driver.commit_calls, 0, "P: nothing commits");
        assert!(driver.joint_first_error.is_none(), "no error is invented");
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
    }

    /// J12/J13 × replace_foreign (X O): a foreign completion refuses
    /// with its proof unchanged; the retained lane is kept.
    fn replace_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::ReplaceForeign));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = joint_lane(io, true);
        let domain = lane.domain();
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        lane.set_test_joint_frame(false);
        driver.seat.install(lane);
        let (_, _) = retain_publication(&mut driver, state, event, false);
        let foreign = NativeDomainId::try_mint().expect("mintable");
        let offered = SessionNativeCompletion::scripted(foreign);
        let lane = driver.seat.lane().expect("lane");
        match driver
        .coordinator
        .retire_joint_domain_with_lane(lane, offered)
    {
        Err((returned, crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain)) => {
            assert_eq!(
                returned.domain(),
                foreign,
                "X: the refusal returns the completion unchanged"
            );
        }
        outcome => panic!("a foreign completion refuses, got {outcome:?}"),
    }
        assert!(driver.seat.is_taken(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
    }

    /// J12/J13 × capture_error (O P E / O E): a capture commit fails
    /// once during the drain; nothing replays, and the lane joins
    /// normally. J13 keeps its retention error; J12's failure strikes
    /// the best-effort terminal commit (the fault is consumed) and the
    /// F9 rule swallows it, like the sink.
    fn capture_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::CaptureError));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        driver.seat.install(joint_lane(io, true));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        // The pending commit publishes; the capture error strikes the drain.
        driver.seat.set_commit_pending(false);
        // The seal drains before the completion, as in production.
        driver
            .seat
            .lane_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        super::super::fail_next_classic_commit_for_test("the capture failure");
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
        if state == JointState::J13 {
            assert!(
                zero_pass.is_none(),
                "no zero-pass report beside a retention error"
            );
        } else {
            let zero = zero_pass.expect("the stop delivered before the capture failure");
            assert_eq!(zero.cause, ZeroPassCause::OperatorStop, "cause kept");
        }
        if state == JointState::J13 {
            let error = error.expect("the capture error is kept");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the capture failure: {error:#}"
            );
        } else {
            assert!(
                error.is_none(),
                "E: the best-effort terminal commit swallows the capture failure"
            );
            assert!(
                super::super::take_classic_commit_fault_for_test().is_none(),
                "E: the capture failure struck once"
            );
        }
        assert_eq!(
            driver.commit_calls, 1,
            "P: the drain commits once, never replayed"
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "inventory capture failed")
            .collect();
        if state == JointState::J13 {
            assert_eq!(
                failures.len(),
                1,
                "E: one failure gap: {:?}",
                gaps(&mut driver)
            );
        } else {
            assert!(
                failures.is_empty(),
                "E: the swallowed failure records nothing: {:?}",
                gaps(&mut driver)
            );
        }
        assert_eq!(driver.joint_begin_calls, 1, "O: the finish begins once");
        assert!(
            driver.seat.is_empty(),
            "O: the wound-down lane completes"
        );
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert!(
            driver.joint_first_error.is_none(),
            "no finish error beside the capture failure"
        );
    }
