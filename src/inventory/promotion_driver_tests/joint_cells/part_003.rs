
    /// J12/J13 × sink_failure (E P): the stop sink fails once during
    /// the drain; the error is kept, the stop is never re-emitted.
    fn sink_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::SinkFailure));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        // The pending commit publishes; the sink fails on the stop.
        driver.seat_mut().set_commit_pending(false);
        // The seal drains before the completion, as in production.
        driver
            .seat_mut()
            .lane_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        let mut stops = 0;
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, point| {
                if matches!(point, Publish::Stop { .. }) {
                    stops += 1;
                    return Err(anyhow::anyhow!("the sink failure"));
                }
                Ok(())
            });
        if state == JointState::J13 {
            assert_eq!(
                stops, 0,
                "P: the retained error suppresses the stop; the sink never strikes"
            );
        } else {
            assert_eq!(stops, 1, "P: the failed stop is never re-emitted");
        }
        if state == JointState::J13 {
            let error = error.expect("E: the first error is kept");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the sink failure: {error:#}"
            );
        } else {
            assert!(
                error.is_none(),
                "E: the best-effort sink failure keeps the run-status channel"
            );
        }
    }

    /// J12/J13 × held_install (O P H / O E H): the stop begins the
    /// active finish once and reclaims the held install once with
    /// RunStopped; nothing installs, the lane stays live.
    fn heldinstall_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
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
        driver.seat_mut().install(joint_lane(io, true));
        let domain = driver.seat().lane().expect("lane").domain();
        let (_, error) = retain_publication(&mut driver, state, event, false);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(
            driver.spies().reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            !driver.selected().has_pending_install(),
            "H: nothing installs after the stop"
        );
        assert!(
            driver
                .seat()
                .lane()
                .is_some_and(|lane| lane.domain() == domain),
            "H: the live lane stays"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        assert_eq!(driver.spies().commit_calls, 0, "P: the stop commits nothing");
        assert_eq!(
            driver.spies().terminal_seq_calls, 0,
            "the joint stop runs no terminal sequence"
        );
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
        assert_reclaim_settled(&mut driver);
    }

    /// J12/J13 × sigint2 (O T G / O T E): the second stop holds the
    /// retained lane through the typed exit: no join, no mint.
    fn sigint2_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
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
        driver.seat_mut().install(joint_lane(io, true));
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.set_completion_source(Box::new(source));
        let (_, error) = retain_publication(&mut driver, state, event, false);
        driver.on_stop_requested();
        driver.on_stop_requested();
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "T: the second stop abandons"
        );
        assert!(driver.seat().is_empty(), "T: the lane is held");
        assert_eq!(drops.get(), 0, "O: held means never dropped");
        assert_eq!(polls.get(), 0, "T: the typed exit never joins");
        assert_eq!(
            mint_polls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "T: the typed exit never mints"
        );
        assert_eq!(
            driver.spies().terminal_seq_calls, 0,
            "G: the stops run no terminal I/O"
        );
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "T: exactly one hold gap: {:?}",
            gaps(&mut driver)
        );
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

    joint_cell!(
        joint_cell_j0_cancel,
        JointState::J0,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j0_promote,
        JointState::J0,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j0_held_install,
        JointState::J0,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j0_replace_foreign,
        JointState::J0,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j0_sigint2,
        JointState::J0,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j1_cancel,
        JointState::J1,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j1_promote,
        JointState::J1,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j1_held_install,
        JointState::J1,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j1_replace_foreign,
        JointState::J1,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j1_sigint2,
        JointState::J1,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j2_cancel,
        JointState::J2,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j2_promote,
        JointState::J2,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j2_held_install,
        JointState::J2,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j2_replace_foreign,
        JointState::J2,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j2_sigint2,
        JointState::J2,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j3_cancel,
        JointState::J3,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j3_promote,
        JointState::J3,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j3_held_install,
        JointState::J3,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j3_replace_foreign,
        JointState::J3,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j3_sigint2,
        JointState::J3,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j4_cancel,
        JointState::J4,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j4_promote,
        JointState::J4,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j4_held_install,
        JointState::J4,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j4_replace_foreign,
        JointState::J4,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j4_sigint2,
        JointState::J4,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j5_cancel,
        JointState::J5,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j5_promote,
        JointState::J5,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j5_held_install,
        JointState::J5,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j5_replace_foreign,
        JointState::J5,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j5_sigint2,
        JointState::J5,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j6_cancel,
        JointState::J6,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j6_promote,
        JointState::J6,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j6_held_install,
        JointState::J6,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j6_replace_foreign,
        JointState::J6,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j6_sigint2,
        JointState::J6,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j7_cancel,
        JointState::J7,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j7_promote,
        JointState::J7,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j7_held_install,
        JointState::J7,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j7_replace_foreign,
        JointState::J7,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j7_sigint2,
        JointState::J7,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j8_cancel,
        JointState::J8,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j8_promote,
        JointState::J8,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j8_held_install,
        JointState::J8,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j8_replace_foreign,
        JointState::J8,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j8_sigint2,
        JointState::J8,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j9_cancel,
        JointState::J9,
        JointEvent::Cancel,
        cancel_disp_body
    );
    joint_cell!(
        joint_cell_j9_promote,
        JointState::J9,
        JointEvent::Promote,
        promote_disp_body
    );
    joint_cell!(
        joint_cell_j9_held_install,
        JointState::J9,
        JointEvent::HeldInstall,
        heldinstall_disp_body
    );
    joint_cell!(
        joint_cell_j9_replace_foreign,
        JointState::J9,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j9_sigint2,
        JointState::J9,
        JointEvent::Sigint2,
        sigint2_disp_body
    );
    joint_cell!(
        joint_cell_j9_stop,
        JointState::J9,
        JointEvent::Stop,
        stop_disp_body
    );
    joint_cell!(
        joint_cell_j9_deadline,
        JointState::J9,
        JointEvent::Deadline,
        deadline_disp_body
    );
    joint_cell!(
        joint_cell_j9_capture_error,
        JointState::J9,
        JointEvent::CaptureError,
        capture_disp_body
    );
    joint_cell!(
        joint_cell_j9_sink_failure,
        JointState::J9,
        JointEvent::SinkFailure,
        sink_disp_body
    );
    joint_cell!(
        joint_cell_j11_cancel,
        JointState::J11,
        JointEvent::Cancel,
        cancel_disp_body
    );
    joint_cell!(
        joint_cell_j11_promote,
        JointState::J11,
        JointEvent::Promote,
        promote_disp_body
    );
    joint_cell!(
        joint_cell_j11_held_install,
        JointState::J11,
        JointEvent::HeldInstall,
        heldinstall_disp_body
    );
    joint_cell!(
        joint_cell_j11_replace_foreign,
        JointState::J11,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j11_sigint2,
        JointState::J11,
        JointEvent::Sigint2,
        sigint2_disp_body
    );
    joint_cell!(
        joint_cell_j11_stop,
        JointState::J11,
        JointEvent::Stop,
        stop_disp_body
    );
    joint_cell!(
        joint_cell_j11_deadline,
        JointState::J11,
        JointEvent::Deadline,
        deadline_disp_body
    );
    joint_cell!(
        joint_cell_j11_capture_error,
        JointState::J11,
        JointEvent::CaptureError,
        capture_disp_body
    );
    joint_cell!(
        joint_cell_j11_sink_failure,
        JointState::J11,
        JointEvent::SinkFailure,
        sink_disp_body
    );
    joint_cell!(
        joint_cell_j10_cancel,
        JointState::J10,
        JointEvent::Cancel,
        cancel_graph_body
    );
    joint_cell!(
        joint_cell_j10_promote,
        JointState::J10,
        JointEvent::Promote,
        promote_graph_body
    );
    joint_cell!(
        joint_cell_j10_held_install,
        JointState::J10,
        JointEvent::HeldInstall,
        heldinstall_graph_body
    );
    joint_cell!(
        joint_cell_j10_replace_foreign,
        JointState::J10,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j10_sigint2,
        JointState::J10,
        JointEvent::Sigint2,
        sigint2_graph_body
    );
    joint_cell!(
        joint_cell_j16_retire_own,
        JointState::J16,
        JointEvent::RetireOwn,
        retire_own_16_body
    );
    joint_cell!(
        joint_cell_j12_stop,
        JointState::J12,
        JointEvent::Stop,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j12_deadline,
        JointState::J12,
        JointEvent::Deadline,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j12_cancel,
        JointState::J12,
        JointEvent::Cancel,
        cancel_pub_body
    );
    joint_cell!(
        joint_cell_j12_promote,
        JointState::J12,
        JointEvent::Promote,
        promote_pub_body
    );
    joint_cell!(
        joint_cell_j12_replace_foreign,
        JointState::J12,
        JointEvent::ReplaceForeign,
        replace_pub_body
    );
    joint_cell!(
        joint_cell_j12_capture_error,
        JointState::J12,
        JointEvent::CaptureError,
        capture_pub_body
    );
    joint_cell!(
        joint_cell_j12_sink_failure,
        JointState::J12,
        JointEvent::SinkFailure,
        sink_pub_body
    );
    joint_cell!(
        joint_cell_j12_held_install,
        JointState::J12,
        JointEvent::HeldInstall,
        heldinstall_pub_body
    );
    joint_cell!(
        joint_cell_j12_sigint2,
        JointState::J12,
        JointEvent::Sigint2,
        sigint2_pub_body
    );
    joint_cell!(
        joint_cell_j13_stop,
        JointState::J13,
        JointEvent::Stop,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j13_deadline,
        JointState::J13,
        JointEvent::Deadline,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j13_cancel,
        JointState::J13,
        JointEvent::Cancel,
        cancel_pub_body
    );
    joint_cell!(
        joint_cell_j13_promote,
        JointState::J13,
        JointEvent::Promote,
        promote_pub_body
    );
    joint_cell!(
        joint_cell_j13_replace_foreign,
        JointState::J13,
        JointEvent::ReplaceForeign,
        replace_pub_body
    );
    joint_cell!(
        joint_cell_j13_capture_error,
        JointState::J13,
        JointEvent::CaptureError,
        capture_pub_body
    );
    joint_cell!(
        joint_cell_j13_sink_failure,
        JointState::J13,
        JointEvent::SinkFailure,
        sink_pub_body
    );
    joint_cell!(
        joint_cell_j13_held_install,
        JointState::J13,
        JointEvent::HeldInstall,
        heldinstall_pub_body
    );
    joint_cell!(
        joint_cell_j13_sigint2,
        JointState::J13,
        JointEvent::Sigint2,
        sigint2_pub_body
    );

    /// A handoff that arrives after the stop seats no lane, even if a tick
    /// still comes; before the stop the same handoff is seated.
    #[test]
    fn no_held_install_is_seated_after_the_stop() {
        for stopped in [false, true] {
            let mut coordinator = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coordinator, headless.display);
            if stopped {
                driver.on_stop_requested();
            }
            plant_held_install(&mut driver);
            driver.on_tick();
            assert_eq!(driver.seat().is_taken(), !stopped);
            assert_eq!(driver.selected().has_pending_install(), stopped);
        }
    }

    /// A request still queued at the stop is not taken by a later tick;
    /// before the stop the same tick takes it.
    #[test]
    fn no_queued_request_is_taken_after_the_stop() {
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        for stopped in [false, true] {
            let mut coordinator = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coordinator, headless.display);
            if stopped {
                driver.on_stop_requested();
            }
            let display = driver.display_mut().expect("display");
            assert!(display.promotion_enable(CaptureId::new(11)));
            display
                .queue_promotion_request_for_test(
                    crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test(),
                    CallerId(3),
                    ModuleId(5),
                )
                .expect("exact pair queues");
            driver.on_tick();
            let display = driver.display_mut().expect("display");
            assert_eq!(display.take_promotion_request().is_some(), stopped);
        }
    }
