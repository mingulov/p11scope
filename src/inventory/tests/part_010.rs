
// Retained dispositions, suspension and the finite-stop consumer
// (§6.1, §6.3, §6.4, §7): the driver fixtures live beside the
// promotion tests; only the coordinator stays local (it would
// collide with this module's own).
use super::promotion_driver_tests::{
    CountingSource, WindDownIo, completed_joint_lane, driver_with_display, gaps, headless_display,
    joint_lane, queue_request, wind_down_lane,
};
use crate::inventory_capture::{
    BlockDisposition, ClassicCompletion, ClassicOutcome, FacadeLane, LoopClock, Publish,
    RetainedBlock, RetainedClassicRun, RetainedWorkBudget, Stopped, ZERO_PASS_GAP_SUBJECT,
    ZeroPassCause, ZeroPassStop,
};
use crate::inventory_promotion::PromotionState;

/// A consumption clock over a caller-held stop closure: the
/// retained run already sampled its cause, so this clock only
/// bounds native steps. Shared with the Driver cells.
pub(crate) fn consume_clock(stop_now: &dyn Fn() -> bool) -> LoopClock<'_> {
    LoopClock {
        deadline: None,
        stop: stop_now,
        second_stop: &|| false,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    }
}

/// Retain through the real classic loop: the caller presets the
/// pending publication (Polling, or the commit flag) and seats
/// the lane; the loop suspends at its first wait site with the
/// requested stop cause, before any collection. Scan lane: no
/// native owner, no BPF. Shared with the Driver cells.
pub(crate) fn retain_with_cause(
    driver: &mut ClassicDriver<'_>,
    cause: ZeroPassCause,
    initial_error: Option<anyhow::Error>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let stop = cause == ZeroPassCause::OperatorStop;
    let stop_now = || stop;
    let clock = LoopClock {
        deadline: (cause == ZeroPassCause::Deadline)
            .then(|| std::time::Instant::now() - std::time::Duration::from_secs(1)),
        stop: &stop_now,
        second_stop: &|| false,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    crate::inventory_capture::run_classic_finalizing(
        driver,
        None,
        &clock,
        initial_error,
        &mut |_, _| Ok(()),
    )
}

/// Retain with an error but no stop cause: the initial-error
/// path suspends on the pending publication without sampling
/// any stop. The N1 wait needs its causeless run.
pub(crate) fn retain_with_error_no_stop(
    driver: &mut ClassicDriver<'_>,
    text: &str,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let stop_now = || false;
    let clock = LoopClock {
        deadline: None,
        stop: &stop_now,
        second_stop: &|| false,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    crate::inventory_capture::run_classic_finalizing(
        driver,
        None,
        &clock,
        Some(anyhow::anyhow!("{text}")),
        &mut |_, _| Ok(()),
    )
}

/// The retained run beside its driver, or an assertion failure
/// naming the missing retention. Shared with the Driver cells.
pub(crate) fn retained_run_of(
    outcome: crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane>,
) -> (
    RetainedClassicRun<crate::inventory_capture::FacadeLane>,
    Option<anyhow::Error>,
) {
    assert!(
        outcome.retained.is_some(),
        "the loop retains its run beside the driver"
    );
    match outcome.into_completion() {
        Ok(ClassicCompletion::Retained { run, error }) => (run, error),
        _ => panic!("retention keeps the run"),
    }
}

#[test]
fn suspended_hooks_service_only_joint_frame_and_finish() {
    use std::cell::Cell;
    use std::rc::Rc;

    // The suspension gate latches only (§6.2): no terminal I/O,
    // no drain, no publication, no owner extraction.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.on_publication_suspended();
        assert!(driver.stop().suspended(), "the hook latches suspension");
        assert_eq!(driver.spies().terminal_seq_calls, 0, "no terminal sequence");
        assert_eq!(driver.spies().joint_begin_calls, 0, "no finish begin");
        assert_eq!(driver.spies().joint_step_calls, 0, "no driver step");
        assert_eq!(driver.spies().joint_commit_polls, 0, "no commit poll");
        assert_eq!(driver.spies().commit_calls, 0, "no commit");
        assert!(driver.seat().is_taken(), "no owner extraction at the gate");
        assert!(
            !driver
                .seat()
                .lane()
                .expect("lane")
                .joint_finish_disposition_required(),
            "no latch at the gate"
        );
    }

    // Eight suspended cycles over a polling Joint lane: the
    // finish polls, everything else stays quiet.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut io = WindDownIo::completing();
        let ticks = Rc::new(Cell::new(0));
        io.ticks = Rc::clone(&ticks);
        // In-flight through the scripted poll: the finish polls
        // on without latching while suspended.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        driver.stop_mut().suspend();
        queue_request(driver.display_mut().expect("display"));
        let display_ticks = driver.display().expect("display").account().ticks;
        for _ in 0..8 {
            driver.on_native_service(None);
            driver.on_tick();
        }
        assert_eq!(
            driver.spies().take_promotion_work_calls, 0,
            "suspension takes no promotion work"
        );
        assert_eq!(
            driver.spies().drive_pending_install_calls, 0,
            "suspension drives no held install"
        );
        assert_eq!(
            driver.spies().service_caller_metadata_calls, 0,
            "suspension services no caller metadata"
        );
        assert_eq!(ticks.get(), 0, "suspension ticks no lane");
        assert_eq!(
            driver.display().expect("display").promotion_state(),
            PromotionState::Queued,
            "the queued request waits untouched"
        );
        assert!(
            driver.selected().is_idle(),
            "no preparation starts while suspended"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "selected promotion refused"),
            "no refusal while suspended: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            driver.spies().joint_step_calls, 8,
            "every cycle polls the joint finish"
        );
        assert_eq!(
            driver.spies().joint_commit_polls, 0,
            "no pending commit means no commit poll"
        );
        assert_eq!(driver.spies().joint_begin_calls, 0, "polling never re-begins");
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Polling,
            "an in-flight lane polls without latching"
        );
        assert!(driver.seat().is_taken(), "the polling lane is kept");
        assert_eq!(
            driver.display().expect("display").account().ticks,
            display_ticks + 8,
            "every cycle still ticks the display"
        );
    }

    // A legacy lane gets nothing while suspended: no lane tick,
    // and the lane survives (no finish step exists for it).
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut io = WindDownIo::completing();
        let ticks = Rc::new(Cell::new(0));
        io.ticks = Rc::clone(&ticks);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_frame(false);
        lane.set_test_joint_machine(false);
        driver.seat_mut().install(lane);
        driver.stop_mut().suspend();
        for _ in 0..8 {
            driver.on_tick();
        }
        assert_eq!(ticks.get(), 0, "a legacy lane is not ticked");
        assert_eq!(driver.spies().joint_begin_calls, 0, "no begin for legacy");
        assert_eq!(driver.spies().joint_step_calls, 0, "no step for legacy");
        assert!(
            driver.seat().is_taken(),
            "the legacy lane survives suspension"
        );
        // Positive control: unsuspended, the same lane ticks.
        driver.stop_mut().pose_suspended(false);
        driver.on_tick();
        assert_eq!(ticks.get(), 1, "the spy observes a real lane tick");
    }

    // A pending commit polls the joint commit, never begins.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_commit_pending(true);
        driver.stop_mut().suspend();
        driver.on_tick();
        assert_eq!(
            driver.spies().joint_commit_polls, 1,
            "one suspended cycle polls the pending commit"
        );
        assert_eq!(
            driver.spies().joint_begin_calls, 0,
            "a pending commit never begins the finish"
        );
    }

    // After the commit completes, the finish begins once; a
    // polling lane then polls its finish every cycle.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.stop_mut().suspend();
        driver.on_tick();
        assert_eq!(
            driver.spies().joint_begin_calls, 1,
            "after the commit completes, the finish begins once"
        );
        assert_eq!(
            driver.spies().joint_commit_polls, 0,
            "no pending commit means no commit poll"
        );

        {
            let mut coordinator2 = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coordinator2, headless.display);
            driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
            driver.seat_mut().set_finish(JointFinishDriver::Polling);
            driver.stop_mut().suspend();
            for _ in 0..8 {
                driver.on_tick();
            }
            assert!(
                driver.spies().joint_step_calls >= 1,
                "a polling lane polls its finish: {}",
                driver.spies().joint_step_calls
            );
        }
    }

    // Positive controls: unsuspended hooks run everything the
    // suspended cycles above skipped.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        queue_request(driver.display_mut().expect("display"));
        driver.on_native_service(None);
        driver.on_tick();
        assert_eq!(
            driver.spies().service_caller_metadata_calls, 1,
            "the metadata spy observes a real service"
        );
        assert_eq!(
            driver.spies().take_promotion_work_calls, 1,
            "the take spy observes a real take"
        );
        assert_eq!(
            driver.spies().drive_pending_install_calls, 1,
            "the install spy observes a real drive"
        );
        assert_ne!(
            driver.display().expect("display").promotion_state(),
            PromotionState::Queued,
            "unsuspended, the request is taken"
        );
    }
}

#[test]
fn joint_driver_retained_path_begins_finish_from_suspended_tick() {
    // The retained path begins from the suspended tick, never
    // through the stop request: an unfinished lane abandons
    // through the begin refusal with the stop unlatched.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.stop_mut().suspend();
        driver.on_tick();
        assert_eq!(
            driver.spies().joint_begin_calls, 1,
            "the suspended tick begins the retained finish once"
        );
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "the begin refusal abandons"
        );
        assert!(
            !driver.stop().requested(),
            "the retained path never calls on_stop_requested"
        );
        assert_eq!(
            driver.spies().terminal_seq_calls, 0,
            "no terminal sequence on the retained path"
        );
        assert!(driver.stop().suspended(), "suspension sticks");
    }
    // Twin: a finished lane resumes at the wound-down phase.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
        driver.stop_mut().suspend();
        driver.on_tick();
        assert_eq!(driver.spies().joint_begin_calls, 1, "the tick begins once");
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Published,
            "a finished lane resumes at the wound-down phase"
        );
        assert!(
            !driver.stop().requested(),
            "the retained path never calls on_stop_requested"
        );
        assert!(
            driver.seat().is_taken(),
            "the published lane is kept for the wound-down"
        );
    }
}

#[test]
fn dispose_retained_publication_steps_joint_driver_once_per_call() {
    use std::time::{Duration, Instant};

    fn budget() -> RetainedWorkBudget {
        RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        }
    }

    // NotBegun with a pending commit: one commit poll, no begin.
    // The pending commit itself suspends the loop.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_commit_pending(true);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        assert!(driver.stop().suspended(), "retention suspends the driver");
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::NotBegun,
            "retention begins nothing"
        );
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(driver.spies().joint_commit_polls, 1, "one call polls once");
        assert_eq!(driver.spies().joint_begin_calls, 0, "a pending commit never begins");
        assert_eq!(driver.spies().joint_step_calls, 0, "no begun step runs");
        // The substituted commit refusal takes the finite stop, so
        // nothing stays pending afterwards.
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "the held lane leaves nothing pending"
        );
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "the commit refusal abandons"
        );
        assert!(driver.seat().is_empty(), "the lane is held");
    }

    // NotBegun with no pending commit: one begin, no commit poll.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        driver.seat_mut().set_finish(JointFinishDriver::NotBegun);
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(driver.spies().joint_begin_calls, 1, "one call begins once");
        assert_eq!(driver.spies().joint_commit_polls, 0, "no pending commit, no poll");
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "the held lane leaves nothing pending"
        );
    }

    // Polling: each call polls the finish once and stays pending.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        // In-flight through the scripted poll: the finish polls
        // on without latching.
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        let mut budget = budget();
        for step in 1..=3 {
            let disposition: Result<BlockDisposition, anyhow::Error> =
                driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
            assert_eq!(
                driver.spies().joint_step_calls, step,
                "call {step} spends one finish poll"
            );
            assert_eq!(
                disposition.unwrap(),
                BlockDisposition::Pending,
                "a polling finish holds its block"
            );
        }
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Polling,
            "an in-flight lane polls without latching"
        );
        assert!(driver.seat().is_taken(), "the polling lane is kept");
        assert_eq!(driver.spies().joint_begin_calls, 0, "polling never re-begins");
        assert_eq!(driver.spies().joint_commit_polls, 0, "polling polls no commit");
    }

    // Published: one wound-down poll; the published publication
    // resolves while the detach keeps reaping on ticks.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let (io, gate) = WindDownIo::gated();
        let polls = std::rc::Rc::clone(&io.polls);
        driver.seat_mut().install(joint_lane(io, true));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        driver.seat_mut().set_finish(JointFinishDriver::Published);
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(polls.get(), 1, "one call reaps the detach once");
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "a published finish resolves its publication block"
        );
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Published,
            "the pending detach keeps its phase"
        );
        assert!(driver.seat().is_taken(), "the lane is kept");
        assert!(
            driver.joint_first_error().get().is_none(),
            "no error on the wound-down path"
        );
        // Our gate handle drops; the detach stays pending, never joined.
        drop(gate);
    }
}

#[test]
fn dispose_retained_publication_abandons_on_i2_trigger() {
    use std::time::{Duration, Instant};

    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = std::rc::Rc::new(std::cell::Cell::new(0));
    io.drop_spy = Some(std::rc::Rc::clone(&drops));
    let detach_polls = std::rc::Rc::clone(&io.polls);
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, _) = retained_run_of(outcome);
    let revision_before = driver.coordinator().registry().facts_revision();
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let disposition: Result<BlockDisposition, anyhow::Error> =
        driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
    assert_eq!(
        disposition.unwrap(),
        BlockDisposition::Resolved,
        "the abandoned lane leaves nothing pending"
    );
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the I2 trigger abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(detach_polls.get(), 0, "the abandon never joins");
    assert_eq!(
        driver.coordinator().registry().facts_revision(),
        revision_before + 1,
        "the abandon commits once, best effort"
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

#[test]
fn dispose_retained_publication_abandon_names_latched_storage_refusal() {
    use std::time::{Duration, Instant};

    // Clear the posed reason even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    // Substituted lanes carry no live machine to latch, so the
    // storage refusal is posed (like the lane's `scripted_*` seams
    // stage machine behavior); the hold still reads it through the
    // production accessor. The lane's own Finish flag stays a
    // different refusal, so the machine latch must win by name.
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = std::rc::Rc::new(std::cell::Cell::new(0));
    io.drop_spy = Some(std::rc::Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, _) = retained_run_of(outcome);
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let disposition: Result<BlockDisposition, anyhow::Error> =
        driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
    assert_eq!(
        disposition.unwrap(),
        BlockDisposition::Resolved,
        "the abandoned lane leaves nothing pending"
    );
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the I2 trigger abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("provider_storage_refused"),
        "the first error names the latched refusal"
    );
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(
        abandons.as_slice(),
        &[(
            "joint finish abandoned for exit".to_string(),
            "provider_storage_refused".to_string()
        )],
        "the abandon gap names the latched refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_fail_held_gap_names_latched_storage_refusal() {
    // Clear the posed reason even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    // No graph refusal is seeded, so the coordinator's terminal
    // refusal stays None: only the posed machine latch can name
    // the hold. The commit poll fails with a different,
    // non-retryable refusal, so the latch must win by name.
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_commit_pending(true);
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the finished-lane refusal abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("provider_storage_refused"),
        "the first error names the latched refusal"
    );
    let held: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish held for exit")
        .collect();
    assert_eq!(
        held.as_slice(),
        &[(
            "joint finish held for exit".to_string(),
            "provider_storage_refused".to_string()
        )],
        "the held gap names the latched refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_fail_held_gap_names_graph_refusal_first() {
    // Precedence twin: with both a terminal graph refusal and a
    // posed machine latch, the graph refusal wins in the first
    // error and the held gap, matching the hold's documented
    // graph-first order.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coordinator = coordinator();
    coordinator
        .seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    driver.seat_mut().install(lane);
    driver.seat_mut().set_commit_pending(true);
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the finished-lane refusal abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("terminal graph refused before native mutation"),
        "the first error names the graph refusal"
    );
    let held: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish held for exit")
        .collect();
    assert_eq!(
        held.as_slice(),
        &[(
            "joint finish held for exit".to_string(),
            "terminal graph refused before native mutation".to_string()
        )],
        "the held gap names the graph refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_running_conversion_names_phase_and_rearms_in_the_stop() {
    // The terminal not-begun step converts a running-commit refusal
    // like the Poll path and names the same suffix: the latched
    // phase and the earlier re-arms (posed: substituted lanes seat
    // no live machine).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    lane.set_scripted_joint_latched_phase_for_test(Some("BindingKeys"));
    lane.set_scripted_joint_rearms_for_test(3);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_commit_pending(true);
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the conversion abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at BindingKeys; the lane had already continued past 3 interruptions; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the phase and the earlier re-arms"
    );
}

#[test]
fn dispose_retained_non_joint_blocks_resolve_through_table() {
    use std::time::{Duration, Instant};

    // Blocks the loop's table owns resolve with no driver step,
    // on joint and legacy lanes alike.
    for joint in [true, false] {
        for block in [
            RetainedBlock::Publication,
            RetainedBlock::Collected,
            RetainedBlock::ScopedCompletion,
            RetainedBlock::Native,
        ] {
            // A joint lane only reaches this arm for non-joint
            // blocks; Publication on a joint lane steps above.
            if joint && block == RetainedBlock::Publication {
                continue;
            }
            let mut coord = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coord, headless.display);
            let mut lane = joint_lane(WindDownIo::completing(), true);
            if !joint {
                lane.set_test_joint_frame(false);
                lane.set_test_joint_machine(false);
            }
            driver.seat_mut().install(lane);
            driver.seat_mut().set_finish(JointFinishDriver::Polling);
            let outcome = super::tests::retain_with_cause(
                &mut driver,
                crate::inventory_capture::ZeroPassCause::OperatorStop,
                None,
            );
            let (mut run, _) = retained_run_of(outcome);
            if !joint {
                driver.seat_mut().set_finish(JointFinishDriver::NotBegun);
            }
            let mut budget = RetainedWorkBudget {
                remaining_actions: 1024,
                deadline: Instant::now() + Duration::from_millis(10),
            };
            let disposition: Result<BlockDisposition, anyhow::Error> =
                driver.dispose_retained(block, &mut run, &mut budget);
            assert_eq!(
                disposition.unwrap(),
                BlockDisposition::Resolved,
                "joint={joint} block={block:?} resolves without a step"
            );
            assert_eq!(driver.spies().joint_begin_calls, 0, "no begin");
            assert_eq!(driver.spies().joint_step_calls, 0, "no step");
            assert_eq!(driver.spies().joint_commit_polls, 0, "no commit poll");
        }
    }
}
