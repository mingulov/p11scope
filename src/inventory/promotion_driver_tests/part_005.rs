
/// Drive one terminal path of a headless driver over `coordinator`
/// with `lane` seated as asked (test only): the real-machine fixtures
/// hand in a coordinator whose publication a real machine left in a
/// given phase. The settle bound is zero, so a settling path holds at
/// once. The direct stop runs its real settle hook, the stuck path
/// its real hold, the final path the real dispatcher and the drop
/// path the real drop; the retained entry and block call the owner
/// with their path (their call sites are pinned by the owner guard).
/// Returns the owner's typed records and the warned lines.
pub(crate) fn run_terminal_path_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    mut lane: crate::inventory_semantics::AttestedSemanticLane,
    seat: TerminalSeatForTest,
    path: TerminalPath,
) -> (Vec<TerminalPublicationRecord>, Vec<String>) {
    lane.set_test_joint_machine(true);
    let headless = headless_display();
    let _ = take_terminal_records_for_test();
    let _ = take_warned_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::ZERO));
    {
        let mut driver = driver_with_display(coordinator, headless.display);
        match seat {
            TerminalSeatForTest::Seated => {
                driver.seat.install(lane);
                driver.seat.set_finish(JointFinishDriver::Polling);
                driver.seat.set_commit_pending(true);
            }
            TerminalSeatForTest::Winding => {
                let domain = lane.domain();
                let mut seat = LaneSeat::new(Some(lane));
                seat.set_finish(JointFinishDriver::Polling);
                driver.retiring = Some(RetiringDomain {
                    domain,
                    completion: None,
                    winding: Some(WindingLane {
                        seat,
                        joint: true,
                        joined: false,
                        stop_disclosed: false,
                    }),
                });
            }
            TerminalSeatForTest::Orphan => ExitRetention::hold(lane),
        }
        match path {
            TerminalPath::DirectStop => driver.settle_joint_finish(),
            TerminalPath::RetainedStuck => {
                driver.hold_stuck_retained_joint_publication(Duration::from_secs(1))
            }
            TerminalPath::FinalDispatch => {
                driver.commit_terminal_disclosures_for_final(true, false)
            }
            TerminalPath::RetainedEntry | TerminalPath::RetainedDispose => {
                driver.own_terminal_joint_publications(path)
            }
            TerminalPath::Drop => {}
        }
    }
    pose_terminal_settle_bound_for_test(None);
    (take_terminal_records_for_test(), take_warned_for_test())
}

/// The owner's backstop: an arm that leaves its publication
/// standing (posed by skipping the arm) is still resolved before
/// the path commits, named "its owner left it standing", and the
/// record says Abandoned.
#[test]
fn terminal_owner_backstop_resolves_a_skipped_arm() {
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let _ = take_terminal_records_for_test();
    SKIP_OWNER_ARM_FOR_TEST.with(|skip| skip.set(true));
    driver.own_terminal_joint_publications(TerminalPath::FinalDispatch);
    SKIP_OWNER_ARM_FOR_TEST.with(|skip| skip.set(false));
    assert!(
        !driver.coordinator.publication_pending(),
        "the backstop resolved it"
    );
    let records = take_terminal_records_for_test();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].owner, PublicationOwner::Orphan);
    assert_eq!(records[0].resolution, TerminalResolution::Abandoned);
    let named: Vec<String> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "unfinished joint publication abandoned")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        named,
        vec![format!(
            "{}; its owner left it standing",
            TerminalPath::FinalDispatch.cause()
        )]
    );
}

/// The drop's operator line warns only for an abandon: a drop with
/// nothing standing records NothingStood and warns no abandon line
/// (the condition's true direction; the cells pin the abandon side).
#[test]
fn drop_with_nothing_standing_warns_no_abandon_line() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let _ = take_terminal_records_for_test();
    let _ = take_warned_for_test();
    {
        let driver = driver_with_display(&mut coordinator, headless.display);
        assert!(!driver.coordinator.publication_pending());
    }
    let records = take_terminal_records_for_test();
    let drops: Vec<_> = records
        .iter()
        .filter(|record| record.path == TerminalPath::Drop)
        .collect();
    assert_eq!(drops.len(), 1, "{records:?}");
    assert_eq!(drops[0].owner, PublicationOwner::Nothing);
    assert_eq!(drops[0].resolution, TerminalResolution::NothingStood);
    let line = drop_abandon_line_for_test();
    let warned = take_warned_for_test();
    assert_eq!(
        warned.iter().filter(|warned| **warned == line).count(),
        0,
        "no abandon, no drop line: {warned:?}"
    );
}

/// The total abandon over every combination of the publication's
/// phase flags, posed (the real-machine cells pin the reachable
/// ones; the context-only, registry-only and unapplied-bound
/// shapes have no real fixture): the lane-owned and the ownerless
/// abandon both leave nothing pending, the arm is the expected
/// one, a resolved phase stages exactly one named gap, and the
/// plain commit after it succeeds.
#[test]
fn joint_abandon_is_total_over_every_phase_combination() {
    use crate::discovery::engine::inventory_coordinator::{
        JointAbandonOutcome, RegistryJointPhase,
    };
    let mut cells = 0;
    for ownerless in [false, true] {
        for context in [false, true] {
            for registry in [
                RegistryJointPhase::Absent,
                RegistryJointPhase::UnappliedUnbound,
                RegistryJointPhase::UnappliedBound,
                RegistryJointPhase::AppliedUnbound,
                RegistryJointPhase::AppliedBound,
            ] {
                let cell = format!("ownerless={ownerless} context={context} {registry:?}");
                let mut coordinator = coordinator();
                if context {
                    coordinator.pose_pending_joint_publication_for_test();
                }
                let flags = match registry {
                    RegistryJointPhase::Absent => None,
                    RegistryJointPhase::UnappliedUnbound => Some((false, false)),
                    RegistryJointPhase::UnappliedBound => Some((false, true)),
                    RegistryJointPhase::AppliedUnbound => Some((true, false)),
                    RegistryJointPhase::AppliedBound => Some((true, true)),
                };
                if let Some((applied, bound)) = flags {
                    coordinator
                        .registry_mut()
                        .pose_joint_phase_for_test(applied, bound);
                }
                let phase = coordinator.joint_publication_phase();
                assert_eq!(
                    (phase.context, phase.registry),
                    (context, registry),
                    "{cell}"
                );
                let record = if ownerless {
                    coordinator.abandon_ownerless_joint_publication("posed".to_string())
                } else {
                    let mut lane = joint_lane(WindDownIo::completing(), false);
                    coordinator.abandon_unfinished_joint_publication(
                        &mut lane,
                        None,
                        "posed".to_string(),
                    )
                };
                let expected = match (context, registry) {
                    (false, RegistryJointPhase::Absent) => JointAbandonOutcome::NothingPending,
                    (true, RegistryJointPhase::Absent) => JointAbandonOutcome::ContextReleased,
                    (
                        _,
                        RegistryJointPhase::UnappliedUnbound | RegistryJointPhase::UnappliedBound,
                    ) => JointAbandonOutcome::CancelledUnapplied,
                    (_, RegistryJointPhase::AppliedUnbound | RegistryJointPhase::AppliedBound) => {
                        JointAbandonOutcome::FinishedFromRecord
                    }
                };
                assert_eq!(record.outcome, expected, "{cell}");
                assert_eq!(record.lane_owned, !ownerless, "{cell}");
                assert!(!coordinator.publication_pending(), "{cell}: nothing pends");
                let named = coordinator
                    .registry()
                    .staged_scope_gaps_for_test()
                    .into_iter()
                    .filter(|(subject, _)| subject == "unfinished joint publication abandoned")
                    .count();
                let resolved = usize::from(expected != JointAbandonOutcome::NothingPending);
                assert_eq!(named, resolved, "{cell}: one named gap per resolved phase");
                coordinator
                    .commit_batch(false)
                    .unwrap_or_else(|error| panic!("{cell}: plain commit: {error:#}"));
                cells += 1;
            }
        }
    }
    assert_eq!(cells, 20);
}

/// The retained path's terminal owner: a retained run (the real
/// loop suspended it) drains beside a winding whose finish still
/// owns an unfinished publication. The retained entry settles or
/// holds the winding before any retained commit, so the drain
/// ends with the hold's named cause (no refused commit), the
/// drained unarmed-retry row and the abandon publish exactly
/// once, and nothing pends.
#[test]
fn retained_path_resolves_a_winding_publication_before_its_commits() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated = joint_lane(WindDownIo::completing(), false);
    seated.set_scripted_joint_begin_for_test(Some(Ok(())));
    seated.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat.install(seated);
    driver.seat.set_commit_pending(true);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = super::tests::retained_run_of(outcome);
    // The lane that suspended the loop leaves; a winding whose
    // finish strands its publication stays beside the run.
    if let Some(lane) = driver.seat.unseat() {
        ExitRetention::hold(lane);
    }
    driver.seat.set_commit_pending(false);
    winding_with_pending_publication(&mut driver, None, true);
    let _ = take_terminal_records_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(120)));
    let stop_now = || false;
    let clock = super::tests::consume_clock(&stop_now);
    let (_stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        Duration::from_secs(5),
    );
    pose_terminal_settle_bound_for_test(None);
    // The held winding keeps its typed cause as the run error, as
    // on the direct stop's bound hold.
    assert_eq!(
        error.map(|error| error.to_string()).as_deref(),
        Some("joint finish settle bound reached"),
        "the hold names its cause"
    );
    assert!(!driver.coordinator.publication_pending(), "nothing pends");
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    let records = take_terminal_records_for_test();
    let entry: Vec<_> = records
        .iter()
        .filter(|record| record.path == TerminalPath::RetainedEntry)
        .collect();
    assert_eq!(entry.len(), 1, "{records:?}");
    assert_eq!(entry[0].owner, PublicationOwner::Winding);
    assert_eq!(entry[0].resolution, TerminalResolution::Abandoned);
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
}

/// The winding settle's completion: a winding whose begun finish
/// publishes after two pending polls completes its publication on
/// every path that settles a winding (the direct stop, the
/// retained entry and the retained block). The owner records
/// Finished, the finish is Published with its lane still owned by
/// the winding, no hold, abandon or bound gap stages, and the
/// commit after it publishes none of them.
#[test]
fn winding_settle_completes_a_publishing_finish() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    for path in [
        TerminalPath::DirectStop,
        TerminalPath::RetainedEntry,
        TerminalPath::RetainedDispose,
    ] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let receipt = BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        };
        winding_with_pending_publication(
            &mut driver,
            Some(vec![
                Ok(JointCommitProgress::Pending),
                Ok(JointCommitProgress::Pending),
                Ok(JointCommitProgress::Published(receipt)),
            ]),
            true,
        );
        let polls_before = winding_polls(&driver);
        let _ = take_terminal_records_for_test();
        pose_terminal_settle_bound_for_test(Some(Duration::from_secs(5)));
        crate::inventory_semantics::scripted_finish_completes_posed_for_test(true);
        match path {
            TerminalPath::DirectStop => {
                driver.on_stop_requested();
                driver.settle_joint_finish();
            }
            _ => driver.own_terminal_joint_publications(path),
        }
        crate::inventory_semantics::scripted_finish_completes_posed_for_test(false);
        pose_terminal_settle_bound_for_test(None);
        let records = take_terminal_records_for_test();
        let owned: Vec<_> = records
            .iter()
            .filter(|record| record.path == path)
            .collect();
        assert_eq!(owned.len(), 1, "{path:?}: {records:?}");
        assert_eq!(owned[0].owner, PublicationOwner::Winding, "{path:?}");
        assert_eq!(
            owned[0].resolution,
            TerminalResolution::Finished,
            "{path:?}: the settle completed the winding's publication"
        );
        assert!(!driver.coordinator.publication_pending(), "{path:?}");
        assert_eq!(
            winding_state(&driver),
            (JointFinishDriver::Published, true),
            "{path:?}: published, never held"
        );
        assert_eq!(
            winding_polls(&driver) - polls_before,
            3,
            "{path:?}: the settle stepped every scripted poll"
        );
        assert_eq!(driver.joint_first_error, None, "{path:?}");
        driver
            .coordinator
            .commit_batch(false)
            .expect("the commit after the completed publication runs");
        for subject in [
            "unfinished joint publication abandoned",
            "joint finish settle bound reached",
            "joint finish held for exit",
        ] {
            assert_eq!(
                committed_subject_count(driver.coordinator, subject),
                0,
                "{path:?}: {subject}"
            );
        }
    }
}

/// The winding lane's finish polls so far.
fn winding_polls(driver: &ClassicDriver<'_>) -> usize {
    driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .and_then(|winding| winding.seat.lane())
        .expect("the winding holds its lane")
        .finish_poll_calls_for_test()
}

/// The retained drain bounds a begun seated finish that keeps
/// polling Pending without completing, a shape the machine's
/// no-progress watchdog does not end (a scripted poll bypasses
/// it, as a finish that keeps making progress would reset it):
/// past the settle bound the drain escalates the finish, the hold
/// abandons the standing publication with its named gap, and the
/// drain ends with the bound's cause long before the stuck bound.
/// A late second signal is the test's fail-safe, so a missing
/// bound fails on the cause instead of hanging.
#[test]
fn retained_drain_bounds_a_finish_that_never_completes() {
    let started = Instant::now();
    let fail_safe = move || started.elapsed() > Duration::from_secs(20);
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated = joint_lane(WindDownIo::completing(), false);
    seated.set_scripted_joint_begin_for_test(Some(Ok(())));
    seated.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.seat.install(seated);
    driver.seat.set_commit_pending(true);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = super::tests::retained_run_of(outcome);
    // The seated finish is begun and never completes; its
    // publication stands.
    driver.seat.set_commit_pending(false);
    driver.seat.set_finish(JointFinishDriver::Polling);
    driver
        .seat
        .lane_mut()
        .expect("the seated lane")
        .set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.coordinator.pose_pending_joint_publication_for_test();
    driver.second_signal = Some(&fail_safe);
    let _ = take_terminal_records_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(150)));
    let stop_now = || false;
    let clock = super::tests::consume_clock(&stop_now);
    let (_stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        Duration::from_secs(60),
    );
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the drain ends at the settle bound"
    );
    assert_eq!(
        error.map(|error| error.to_string()).as_deref(),
        Some("joint finish settle bound reached"),
        "the bound names its cause"
    );
    assert!(!driver.coordinator.publication_pending(), "nothing pends");
    assert_eq!(driver.seat.finish(), JointFinishDriver::Abandoned);
    assert!(driver.seat.is_empty(), "the lane is held for exit");
    for (subject, count) in [
        ("joint finish settle bound reached", 1),
        ("unfinished joint publication abandoned", 1),
        ("retained joint publication timed out", 0),
    ] {
        assert_eq!(
            committed_subject_count(driver.coordinator, subject),
            count,
            "{subject}"
        );
    }
}

/// A Joint promotion wind-down whose finish is Polling with its
/// unfinished publication standing, a posed unarmed tally of 5,
/// and a scripted finish poll (`None` keeps the lane's default).
fn winding_with_pending_publication(
    driver: &mut ClassicDriver<'_>,
    poll: Option<Vec<Result<JointCommitProgress, crate::inventory_semantics::SemanticRefusal>>>,
    pending: bool,
) {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    match poll {
        Some(queue) => lane.set_scripted_finish_poll_queue_for_test(queue),
        None => lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending))),
    }
    lane.pose_retry_unarmed_for_test(5);
    driver.seat.install(lane);
    install_promotion_for_wind_down(driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let winding = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .expect("the promotion winds down");
    assert_eq!(
        winding.seat.finish(),
        JointFinishDriver::Polling,
        "the finish is begun"
    );
    if pending {
        driver.coordinator.pose_pending_joint_publication_for_test();
    }
}

/// The winding's finish state and whether its lane is still held
/// by the winding (not by the exit retention).
fn winding_state(driver: &ClassicDriver<'_>) -> (JointFinishDriver, bool) {
    let winding = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .expect("the winding stays retiring");
    (winding.seat.finish(), winding.seat.is_taken())
}

/// The stop owns a winding finish stranded mid-publication: the
/// settle steps it, the bound holds the winding lane for exit,
/// the hold abandons the publication, and the stop's final
/// commit publishes the drained unarmed row with the abandon and
/// the bound, each exactly once.
#[test]
fn stop_during_winding_pending_publication_publishes_the_unarmed_row() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, true);
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(120)));
    let started = Instant::now();
    driver.on_stop_requested();
    driver.settle_joint_finish();
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the settle ends at its bound"
    );
    assert!(
        !driver.coordinator.publication_pending(),
        "the hold abandoned the winding's publication"
    );
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false),
        "the winding lane is held for exit"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish settle bound reached"),
        "the bound keeps its own cause"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the stop's final commit runs past the abandoned publication");
    assert_eq!(
        driver.coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        5
    );
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    for subject in [
        "unfinished joint publication abandoned",
        "joint finish settle bound reached",
        "joint finish held for exit",
    ] {
        assert_eq!(
            committed_subject_count(driver.coordinator, subject),
            1,
            "{subject} publishes once"
        );
    }
}

/// A second operator signal holds the stranded winding at once:
/// same abandon and row, its own cause, no bound gap.
#[test]
fn stop_during_winding_pending_publication_second_signal_holds_at_once() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, true);
    driver.second_signal = Some(&|| true);
    driver.on_stop_requested();
    driver.settle_joint_finish();
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish")
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "joint finish settle bound reached"),
        0,
        "no bound was reached"
    );
}

/// A winding finish whose own step latches a disposition holds
/// through the step's abandon path, before any bound: the
/// publication abandons and the row publishes.
#[test]
fn stop_during_winding_pending_publication_latched_step_abandons() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(
        &mut driver,
        Some(vec![Err(SemanticRefusal::Unavailable)]),
        true,
    );
    pose_terminal_settle_bound_for_test(Some(Duration::from_secs(30)));
    let started = Instant::now();
    driver.on_stop_requested();
    driver.settle_joint_finish();
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the latch ends the settle long before its bound"
    );
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    assert!(!driver.coordinator.publication_pending());
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "joint finish settle bound reached"),
        0
    );
}

/// Healthy twin: a Polling winding with no publication pending
/// blocks no commit, so the stop leaves it to the drop hold as
/// before (never stepped), and the stop disclosure's row
/// publishes with the final commit.
#[test]
fn stop_during_winding_without_publication_keeps_the_drop_hold() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, false);
    driver.on_stop_requested();
    driver.settle_joint_finish();
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Polling, true),
        "the winding stays for the drop hold"
    );
    let polls = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .and_then(|winding| winding.seat.lane())
        .expect("winding lane")
        .finish_poll_calls_for_test();
    assert_eq!(polls, 0, "nothing steps a winding with no publication");
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "promotion wind-down held for exit"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        0
    );
}

/// Committed gaps for one subject, read without publishing:
/// proves what a commit already published (order against it).
fn committed_gaps_by_subject(
    driver: &mut ClassicDriver<'_>,
    subject: &str,
) -> Vec<(String, String)> {
    driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .filter(|(candidate, _)| candidate == subject)
        .collect()
}

#[test]
fn joint_stop_publish_discloses_before_final_commit() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Joint stop that publishes ends with the same honest stop
    // disclosure as the legacy path: exactly one scan-refusal gap
    // plus exactly one call-count line with the lane's lifetime
    // counts, both before the final commit.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.seat.install(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.seat.finish(),
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the finish publishes"
    );
    driver.on_lane_stopped();
    assert_eq!(
        driver.seat.finish(),
        JointFinishDriver::Published,
        "the poll publishes"
    );
    // Production marks the lane finished at publication; the
    // scripted poll only answers progress, so the scaffolding H0
    // stop runs here (its batch drops unstaged, as in joint_lane).
    let _ = driver
        .seat
        .lane_mut()
        .expect("lane")
        .finish_semantic_stop();
    // The seal drains before the completion, as in production: a
    // framed take stays not-ready and the lane never completes.
    driver
        .seat
        .lane_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(driver.seat.is_empty(), "the wound-down lane completes");
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line, before the final commit"
    );
    // The final commit publishes the staged scan-refusal gap.
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
}

#[test]
fn legacy_stop_disclosure_is_unchanged() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Healthy twin: the legacy stop keeps its one gap plus one
    // line with the lane's lifetime counts. Passes before and
    // after the shared-helper refactor.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.seat.install(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        driver.terminal_seq_calls, 1,
        "the terminal sequence runs once; the safety-net hook discloses nothing further"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one legacy stop line"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one legacy scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
}

#[test]
fn legacy_stop_disclosure_names_unsettled_ledger_overflow() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Failure twin of legacy_stop_disclosure_is_unchanged: a run
    // that hit the settle-ledger cap says so on its stop
    // scan-refusal gap, naming the unsettled share.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    let mut counts = scripted_nonzero_stop_counts();
    counts.overflow_refusals = 3;
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.seat.install(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one legacy stop line"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one legacy scan-refusal gap");
    assert_eq!(
        scans[0].1, "12 scan refusals (custody=2 unknown=10) (3 not settled: ledger full)",
        "the gap names the unsettled overflow share"
    );
}
