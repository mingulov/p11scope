/// The operator switches one key-operations lane off while its commit
/// pends, then selects the next one. The passes go on publishing, and
/// nothing the driver kept about the first lane reaches the second.
#[test]
fn cancel_during_a_pending_commit_leaves_nothing_for_the_next_lane() {
    use crate::inventory_capture::PassCommitProgress;
    use crate::inventory_semantics::{JointCommitRefusal, SemanticRefusal};
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);

    let mut first = joint_lane(WindDownIo::completing(), true);
    first.set_scripted_joint_begin_for_test(Some(Ok(())));
    first.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(first);
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Pending)
    ));
    // No live machine here, so its service refuses: the first lane's own
    // refusal, which the driver keeps for that lane's stop.
    driver.on_tick();
    assert!(driver.seat().tick_refusal().is_some());
    for _ in 0..7 {
        assert!(driver.seat_mut().retry_commit(SemanticRefusal::ProviderStorage));
    }

    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(driver.coordinator_mut(), domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.set_completion_source(Box::new(source));
    driver.on_tick();
    assert!(driver.seat().is_empty(), "the cancel took the lane out");
    driver.selected_mut().winding_mut()
        .and_then(|winding| winding.seat_mut().lane_mut())
        .expect("the first lane winds down")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the first lane retired");
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Published)
    ));

    let mut second = joint_lane(WindDownIo::completing(), false);
    second.commit_poll_needs_begin_for_test();
    second.set_scripted_joint_begin_for_test(Some(Ok(())));
    second.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Published(
        crate::discovery::engine::inventory_coordinator::BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.seat_mut().install(second);
    let published = (0..5)
        .filter(|_| {
            matches!(
                driver.poll_commit(true),
                Ok(PassCommitProgress::Published)
            )
        })
        .count();
    assert_eq!(published, 5, "every pass beside the second lane publishes");
    assert_eq!(driver.seat().commit_retries(), 0);

    // The second lane stops without a reason of its own: its gap does not
    // borrow the first lane's.
    driver
        .seat_mut()
        .lane_mut()
        .expect("the second lane is seated")
        .set_scripted_joint_begin_for_test(Some(Err(JointCommitRefusal::DispositionRequired)));
    assert!(matches!(
        driver.poll_commit(true),
        Ok(PassCommitProgress::Published)
    ));
    let stops: Vec<_> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert!(stops[0].1.starts_with("DispositionRequired;"), "{stops:?}");
}

/// Start a preparation whose worker runs until the returned sender fires.
fn start_held_preparation(driver: &mut ClassicDriver<'_>) -> std::sync::mpsc::Sender<()> {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    queue_request(driver.display_mut().expect("display"));
    let request = driver
        .display_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator()
        .reserve_promotion_install()
        .expect("capacity reserves");
    // Production shows the request as preparing from here on.
    let update = request.status_update(crate::inventory_promotion::PromotionOutcome::Preparing);
    driver
        .display_mut()
        .expect("display")
        .set_promotion_status(update);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    driver
        .selected_mut()
        .start(
            request,
            capacity,
            Box::new(StubActivationSource),
            move || {
                let _ = gate.recv();
                PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
            },
        )
        .expect("service starts");
    release
}

fn ended_at_stop(driver: &mut ClassicDriver<'_>) -> usize {
    gaps(driver)
        .iter()
        .filter(|(subject, reason)| {
            subject == "selected promotion ended" && reason == PromotionEnd::RunStopped.label()
        })
        .count()
}

/// No tick follows a stop, so a preparation still running, or a request never
/// taken, is named by the stop itself. A run without one says nothing.
#[test]
fn stop_names_a_promotion_still_under_way() {
    for case in ["preparing", "queued", "none"] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let release = (case == "preparing").then(|| start_held_preparation(&mut driver));
        if case == "queued" {
            queue_request(driver.display_mut().expect("display"));
        }
        driver.on_stop_requested();
        assert_eq!(
            ended_at_stop(&mut driver),
            usize::from(case != "none"),
            "{case}: {:?}",
            gaps(&mut driver)
        );
        if let Some(release) = release {
            release.send(()).expect("the worker waits");
        }
    }
}

/// The retained drain runs no stop hook: its entry names the preparation.
#[test]
fn retained_entry_names_a_promotion_still_under_way() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_commit_pending(true);
    let release = start_held_preparation(&mut driver);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::Deadline,
        None,
    );
    let (run, error) = super::tests::retained_run_of(outcome);
    let stop_now = || false;
    let clock = super::tests::consume_clock(&stop_now);
    let _ = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        Duration::from_millis(200),
    );
    assert_eq!(ended_at_stop(&mut driver), 1, "{:?}", gaps(&mut driver));
    release.send(()).expect("the worker waits");
}

/// A lane is given up while calls still stand in the event ring: its finish
/// was refused, its time ended, a commit of it was stuck, or it was still
/// seated when the report was closed. A lane without key tracking ends in
/// order, but reads only so much of a full ring. The report tells their
/// number, and it says so when the end of the ring was not reached, also if
/// no call at all was read. An end that leaves nothing behind says neither.
#[test]
fn a_forced_end_tells_the_calls_nobody_read() {
    for (end, left, reached) in [
        ("refused", 7, true),
        ("late", 7, true),
        ("late", 7, false),
        ("late", 0, false),
        ("stuck", 7, true),
        ("stuck", 0, false),
        ("seated", 7, true),
        ("seated", 7, false),
        ("seated", 0, false),
        ("in order", 7, true),
        ("in order", 7, false),
        ("in order", 0, true),
    ] {
        take_warned_for_test();
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        io.left_in_ring = (left, reached);
        let mut lane = if end == "in order" {
            wind_down_lane(io)
        } else {
            joint_lane(io, false)
        };
        driver.coordinator_mut().count_calls_of(&lane);
        match end {
            "refused" => {
                lane.mark_collected_finish_requested();
                lane.note_joint_finish_failure(
                    crate::inventory_semantics::SemanticRefusal::ProviderStorage,
                );
            }
            "late" => lane.mark_collected_finish_requested(),
            _ => {}
        }
        driver.seat_mut().install(lane);
        match end {
            "refused" | "late" => {
                driver.seat_mut().set_finish(JointFinishDriver::Polling);
                driver.escalate_joint_finish("joint finish settle bound reached");
            }
            "stuck" => driver.hold_stuck_retained_joint_publication(Duration::from_secs(60)),
            "in order" => driver.run_semantic_terminal_sequence(),
            _ => {}
        }
        assert_eq!(
            driver.seat().is_empty(),
            matches!(end, "refused" | "late" | "stuck")
        );
        driver.commit_settled_aggregate_disclosure();
        let told = take_warned_for_test();
        assert_eq!(
            told.iter()
                .any(|line| line.contains(&format!("collected {left},"))),
            end != "seated",
            "{end}: {told:?}"
        );
        assert!(!told.iter().any(|line| line.contains("told twice")));
        let registry = driver.coordinator_mut().registry_mut();
        let mut rows: Vec<_> = registry
            .settled_gaps_for_test()
            .iter()
            .filter(|gap| gap.subject == "calls missing from the key operations")
            .map(|gap| gap.reason.as_str())
            .collect();
        rows.sort_unstable();
        let mut expected = Vec::new();
        if left != 0 {
            expected.push("7 calls were read but could not be told when the recording ended");
        }
        if !reached {
            expected.push("more calls may be missing: the last records could not be read");
        }
        assert_eq!(rows, expected, "{end} {left} {reached}");
        assert_eq!(registry.calls_untold(), 0);
    }
}
