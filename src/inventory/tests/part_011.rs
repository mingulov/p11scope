
#[test]
fn classic_consumer_retains_run_driver_and_coordinator() {
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.set_display(None);
    let io = WindDownIo::completing();
    let detach_polls = std::rc::Rc::clone(&io.polls);
    driver.seat_mut().install(completed_joint_lane(io));
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    // The suspension gate ran inside retention and did nothing else.
    assert!(driver.stop().suspended(), "retention suspends the driver");
    assert_eq!(
        driver.spies().terminal_seq_calls, 0,
        "the gate runs no terminal I/O"
    );
    assert_eq!(driver.spies().joint_begin_calls, 0, "the gate begins nothing");
    assert_eq!(driver.spies().joint_step_calls, 0, "the gate steps nothing");
    assert_eq!(driver.spies().commit_calls, 0, "the gate commits nothing");
    // The same run, driver and coordinator stay together.
    let (run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
    assert_eq!(run.completed_passes, 0);
    assert!(error.is_none(), "no error on the stop path");
    assert!(driver.seat().is_taken(), "the driver keeps its lane");
    assert_eq!(driver.coordinator().passes(), 0, "the coord stays queryable");
    // The consumer drains the retained run to its terminal outcome.
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    let zero = zero_pass.expect("zero passes by stop report once");
    assert_eq!(zero.cause, ZeroPassCause::OperatorStop, "cause kept");
    assert_eq!(zero.discarded, 0, "nothing collected past the stop");
    let zeros: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == ZERO_PASS_GAP_SUBJECT)
        .collect();
    assert_eq!(zeros.len(), 1, "one zero-pass gap: {:?}", gaps(&mut driver));
    assert!(driver.seat().is_empty(), "the joined lane hands off");
    assert!(detach_polls.get() > 0, "the original detach was polled");
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Published,
        "the finished lane completes without abandonment"
    );
    assert!(driver.joint_first_error().get().is_none());

    // A synchronous first stop of an unfinished Joint lane also
    // returns its abandoned Finish error through the consumer.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        driver.set_display(None);
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        assert!(
            outcome.retained.is_none(),
            "no pending publication means no retention"
        );
        assert!(!driver.stop().suspended(), "a synchronous run never suspends");
        assert_eq!(driver.seat().finish(), JointFinishDriver::Abandoned);
        let first_error = driver.joint_first_error().get().map(str::to_string)
            .expect("the stop hook kept its first error");
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        let error = error.expect("the abandoned Finish returns its original error");
        assert_eq!(error.to_string(), first_error);
        assert_eq!(crate::run::failure_exit_code(&error), 1);
        assert!(
            driver.joint_first_error().get().is_none(),
            "the consumer transferred the original error into the outcome"
        );
        assert!(
            zero_pass.is_some(),
            "today's reads keep the zero-pass report"
        );
    }
}

#[test]
fn dashboard_consumer_retains_run_driver_and_coordinator() {
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let io = WindDownIo::completing();
    let detach_polls = std::rc::Rc::clone(&io.polls);
    driver.seat_mut().install(completed_joint_lane(io));
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = retained_run_of(outcome);
    assert!(driver.display().is_some(), "the dashboard keeps its display");
    let display_ticks = driver.display().expect("display").account().ticks;
    let mut passes = 0;
    let mut stops = 0;
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, point| {
        match point {
            Publish::Pass { .. } => passes += 1,
            Publish::Stop { .. } => stops += 1,
            Publish::Retiring { .. } => {}
        }
        Ok(())
    });
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    assert_eq!(
        zero_pass.map(|zero| zero.cause),
        Some(ZeroPassCause::OperatorStop),
        "cause kept"
    );
    assert_eq!(passes, 0, "retention precedes the first pass");
    assert_eq!(stops, 1, "the stop publishes once");
    assert!(
        driver.display().expect("display").account().ticks > display_ticks,
        "retained service still ticks the dashboard display"
    );
    assert!(driver.seat().is_empty(), "the joined lane hands off");
    assert!(detach_polls.get() > 0, "the original detach was polled");
    assert_eq!(driver.seat().finish(), JointFinishDriver::Published);
    assert!(driver.joint_first_error().get().is_none());
}

#[test]
fn uncertain_native_stop_exits_with_first_error_without_mint() {
    use crate::inventory_semantics::SemanticRefusal;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    // The I2 trigger fires on the first retained hook after the
    // verdict: one poll abandons, holds and keeps the first error.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::nonempty_completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let detach_polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.set_completion_source(Box::new(source));
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, error) = retained_run_of(outcome);
    // G4's closer owes its publication: the retained hook spends
    // its credit stepping the Joint driver, which sees the latch.
    run.block = Some(RetainedBlock::Publication);
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let _clock = crate::clock::posed::pose();
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: crate::clock::now() + Duration::from_millis(10),
    };
    let outcome = crate::inventory_capture::poll_retained_classic(
        &mut driver,
        run,
        error,
        &clock,
        &mut budget,
        &mut |_, _| Ok(()),
    );
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "one hook after the verdict abandons"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error().get(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(detach_polls.get(), 0, "the abandon never joins");
    // The consumer exits with that first error: no mint, no join.
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "nothing minted a completion");
    let error = error.expect("the process outcome carries the first error");
    assert!(
        format!("{error:#}").contains("joint finish disposition required"),
        "the first error exits: {error:#}"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(detach_polls.get(), 0, "the exit never joins");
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

    // Twin: a gated detach never blocks the exit — the finite
    // stop holds without joining while the gate stays shut.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        let (io, gate) = WindDownIo::gated();
        let detach_polls = Rc::clone(&io.polls);
        let mut lane = joint_lane(io, false);
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(
            error.is_some(),
            "the exit carries the first error without the gate"
        );
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "the gated lane still abandons"
        );
        assert_eq!(detach_polls.get(), 0, "a gated detach is never polled");
        drop(gate);
    }

    // The Published wound-down error path skips the abandon: the
    // finish already published, so the hold is direct.
    {
        let mut coordinator3 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator3, headless.display);
        let mut io = WindDownIo::completing();
        io.fail_poll = true;
        driver.seat_mut().install(joint_lane(io, true));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        driver.seat_mut().set_finish(JointFinishDriver::Published);
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(
            error.is_some(),
            "the wound-down refusal exits with its error"
        );
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "the failed wound-down abandons"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a published finish skips the abandon: {:?}",
            gaps(&mut driver)
        );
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
    }

    // A latch on an already-finished lane (the missing-receipt
    // case) skips the abandon too.
    {
        let mut coordinator4 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator4, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
        driver.seat_mut().install(lane);
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(error.is_some(), "the latched error exits");
        assert_eq!(
            driver.seat().finish(),
            JointFinishDriver::Abandoned,
            "the latched finish abandons"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn untouched_graph_refusal_exits_finitely_with_its_reason() {
    use crate::inventory_semantics::SemanticRefusal;
    use std::cell::Cell;
    use std::sync::atomic::Ordering;

    let mut coord = coordinator();
    // The G6 one-short refusal, seeded where the engine leaves it.
    coord.seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.seat_mut().install(lane);
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.set_completion_source(Box::new(source));
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, error) = retained_run_of(outcome);
    // The G6 one-short owes its publication: the drain's first
    // hook steps the Joint driver, which sees the latch.
    run.block = Some(RetainedBlock::Publication);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert_eq!(
        driver.seat().finish(),
        JointFinishDriver::Abandoned,
        "the refused graph takes the finite stop"
    );
    assert!(driver.seat().is_empty(), "the lane is held");
    let error = error.expect("the refusal reason exits");
    assert!(
        format!("{error:#}").contains("terminal graph refused before native mutation"),
        "the exit carries the refusal reason: {error:#}"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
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
    assert_eq!(
        abandons[0].1, "terminal graph refused before native mutation",
        "the abandon records the refusal reason"
    );
}

#[test]
fn zero_pass_stop_cause_reaches_presentation_once() {
    use std::cell::Cell;
    use std::time::Duration;

    // A deadline-retained run reports its cause once: the sampled
    // cause survives a later stop signal unchanged.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.seat_mut().install(completed_joint_lane(WindDownIo::completing()));
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    let (run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, Some(ZeroPassCause::Deadline));
    // A later operator stop never overwrites the recorded cause.
    let stop = Cell::new(true);
    let stop_now = || stop.get();
    let clock = LoopClock {
        deadline: None,
        stop: &stop_now,
        second_stop: &|| false,
        now: &crate::clock::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    let _clock = crate::clock::posed::pose();
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: crate::clock::now() + Duration::from_millis(10),
    };
    let outcome = crate::inventory_capture::poll_retained_classic(
        &mut driver,
        run,
        error,
        &clock,
        &mut budget,
        &mut |_, _| Ok(()),
    );
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    let zero = zero_pass.expect("zero passes by deadline report once");
    assert_eq!(zero.cause, ZeroPassCause::Deadline, "cause kept");
    assert_eq!(zero.discarded, 0, "nothing collected past the stop");
    let reason = zero.gap_reason();
    assert!(
        reason.contains("deadline"),
        "the gap reason names the cause: {reason}"
    );
    let line = zero.stderr_line();
    assert!(
        line.contains("deadline"),
        "the stderr line names the cause: {line}"
    );
    let zeros: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == ZERO_PASS_GAP_SUBJECT)
        .collect();
    assert_eq!(zeros.len(), 1, "one zero-pass gap: {:?}", gaps(&mut driver));
    assert!(driver.seat().is_empty(), "the finished lane hands off");
    assert_eq!(driver.seat().finish(), JointFinishDriver::Published);

    // Twin: a retained first error is never overwritten by the
    // zero-pass staging, which stays suppressed under error.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        driver.seat_mut().install(completed_joint_lane(WindDownIo::completing()));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = retain_with_cause(
            &mut driver,
            ZeroPassCause::OperatorStop,
            Some(anyhow::anyhow!("the retained failure")),
        );
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        let error = error.expect("the first error is kept");
        assert!(
            format!("{error:#}").contains("the retained failure"),
            "the first error is never overwritten: {error:#}"
        );
        assert!(
            zero_pass.is_none(),
            "no zero-pass report beside a first error"
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "inventory capture failed")
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "one failure gap: {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn consumer_keeps_mixed_outcome_and_reports() {
    // Defensive: a retained run beside stopped evidence holds
    // its owners and reports instead of completing either.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, _) = retained_run_of(outcome);
    let mixed = ClassicOutcome {
        stopped: None::<Stopped<FacadeLane>>,
        error: None,
        zero_pass: Some(ZeroPassStop {
            cause: ZeroPassCause::Deadline,
            discarded: 0,
            elapsed: std::time::Duration::from_secs(0),
        }),
        retained: Some(run),
    };
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, zero_pass) = driver.consume_outcome(mixed, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "no stopped owner is minted");
    let error = error.expect("the malformed outcome reports");
    assert!(
        format!("{error:#}").contains("mixed"),
        "the report names the mixture: {error:#}"
    );
    assert_eq!(
        zero_pass.map(|zero| zero.cause),
        Some(ZeroPassCause::Deadline),
        "the zero-pass evidence passes through"
    );
    assert_eq!(driver.spies().joint_step_calls, 0, "nothing polls a mixed outcome");
    assert_eq!(driver.spies().commit_calls, 0, "nothing commits a mixed outcome");
    assert!(
        driver.seat().is_taken(),
        "the mixed arm keeps the driver's lane"
    );
}

#[test]
fn dispose_retained_native_waits_in_table_without_stop() {
    use crate::inventory_capture::{RetainedPass, RetainedTerminalPhase};
    use std::time::Duration;

    // A planted Native block beside no stop: the driver resolves
    // (it owns no native step) and the table holds the uncovered
    // pairing across polls — finite, inventing nothing. The live
    // N1 wait is the capture loop's (T16a).
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), true));
    driver.seat_mut().set_finish(JointFinishDriver::Polling);
    let outcome = retain_with_error_no_stop(&mut driver, "the retained failure");
    let (mut run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, None, "no stop was sampled");
    run.block = Some(RetainedBlock::Native);
    let mut run = Some(run);
    let mut error = error;
    // Posed for the whole test: each poll budget of 10 ms passes only when the
    // poll sleeps, so a busy machine cannot spend it.
    let _clock = crate::clock::posed::pose();
    for hook in 1..=3 {
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let mut budget = RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: crate::clock::now() + Duration::from_millis(10),
        };
        let outcome = crate::inventory_capture::poll_retained_classic(
            &mut driver,
            run.take().expect("held across hooks"),
            error,
            &clock,
            &mut budget,
            &mut |_, _| Ok(()),
        );
        let held = retained_run_of(outcome);
        run = Some(held.0);
        error = held.1;
        assert_eq!(
            run.as_ref().expect("held").block,
            Some(RetainedBlock::Native),
            "hook {hook} holds the uncovered pairing"
        );
    }
    let error = error.expect("the retained failure is kept");
    assert!(
        format!("{error:#}").contains("the retained failure"),
        "no error is invented while waiting: {error:#}"
    );
    assert!(driver.seat().is_taken(), "the waiting lane is kept");

    // The N1 arm shape without a live lane resolves through as
    // a no-op: nothing waits, nothing errors.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        let io = WindDownIo::completing();
        let detach_polls = std::rc::Rc::clone(&io.polls);
        driver.seat_mut().install(completed_joint_lane(io));
        driver.seat_mut().set_finish(JointFinishDriver::Polling);
        let outcome = retain_with_error_no_stop(&mut driver, "the retained failure");
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Native);
        run.pass = RetainedPass::Terminal {
            phase: RetainedTerminalPhase::NativeStop,
        };
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let mut budget = RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: crate::clock::now() + Duration::from_millis(10),
        };
        let outcome = crate::inventory_capture::poll_retained_classic(
            &mut driver,
            run,
            error,
            &clock,
            &mut budget,
            &mut |_, _| Ok(()),
        );
        // The no-op arm clears the block and the planted terminal
        // phase drains to its outcome: nothing waits, nothing errors.
        match outcome.into_completion() {
            Ok(ClassicCompletion::Finalized { error, .. }) => {
                let error = error.expect("the retained failure is kept");
                assert!(
                    format!("{error:#}").contains("the retained failure"),
                    "no error is invented: {error:#}"
                );
            }
            _ => panic!("the no-op arm drains"),
        }
        assert!(driver.seat().is_empty(), "the finished lane hands off");
        assert_eq!(driver.seat().finish(), JointFinishDriver::Published);
        assert!(detach_polls.get() > 0, "the original detach was polled");
    }
}

#[test]
fn take_joined_session_without_recorded_wound_down_refuses() {
    // The §8.3 order enforced in-API: no recorded wound-down,
    // no take — even finished and frameless.
    let coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.take_joined_session(),
            Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
        ),
        "a take without a recorded wound-down refuses"
    );
    // The earlier gates keep their answers: unfinished and
    // framed lanes stay not-ready, not refused.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_frame(false);
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "an unfinished lane stays not-ready"
    );
    let mut lane = joint_lane(WindDownIo::completing(), true);
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "a framed lane stays not-ready"
    );
    drop(coord);
}

#[test]
fn take_joined_session_after_recorded_wound_down_proceeds() {
    // Control: once the wound-down poll records its success,
    // the take proceeds (a substituted lane hands no session).
    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coord, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "the recorded wound-down admits the take"
    );
}

#[test]
fn abandon_finish_for_exit_refuses_second_call() {
    use crate::inventory_semantics::SemanticRefusal;

    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    lane.abandon_finish_for_exit(&mut coord, "native ownership uncertain")
        .expect("the first abandon is admitted");
    coord.commit_batch(false).expect("a fresh coord commits");
    assert_eq!(coord.registry().gaps().len(), 1, "one abandon, one gap");
    assert!(
        matches!(
            lane.abandon_finish_for_exit(&mut coord, "native ownership uncertain"),
            Err(SemanticRefusal::Unavailable)
        ),
        "a second abandon refuses"
    );
    coord.commit_batch(false).expect("a fresh coord commits");
    assert_eq!(
        coord.registry().gaps().len(),
        1,
        "the refused abandon records nothing more"
    );
    assert!(lane.is_finished(), "the lane stays finished");
    assert!(
        matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ),
        "the lane stays retained"
    );
}

#[test]
fn abandon_finish_for_exit_first_call_abandons() {
    use crate::inventory_semantics::SemanticRefusal;

    // Control: the first abandon still builds its terminal batch
    // and retains the lane.
    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    let domain = lane.domain();
    let batch = lane
        .abandon_finish_for_exit(&mut coord, "native ownership uncertain")
        .expect("disposition-required admits the abandon");
    assert!(lane.is_finished(), "the abandon finishes the lane");
    assert_eq!(batch.domain(), domain, "the batch names the lane");
    assert!(batch.is_empty(), "an empty finish abandons empty");
    assert!(
        matches!(
            lane.poll_wound_down(&mut coord, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        ),
        "the retained lane refuses the wound-down"
    );
}

/// The inventory harness's real pending verdict for the
/// presentation-guard tests: a seated Joint driver with an owed
/// commit reads pending; an idle driver does not.
fn harness_pending_verdict(pending: bool) -> bool {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    if pending {
        driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
        driver.seat_mut().set_commit_pending(true);
    }
    driver.publication_pending()
}

#[test]
fn cgroup_fence_holds_while_a_coordinator_publication_pends() {
    // A tick-begun Joint preparation pends at the coordinator with no
    // driver flag; the cgroup fence must still hold so the loop defers
    // the next collection past it (its apply refuses while the previous
    // publication retains the cgroup continuation).
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    *driver.cgroup_mut() = Some(crate::inventory::CgroupDriverState::new(None, None).expect("cgroup state builds"));
    assert!(
        driver.publication_pending(),
        "a cgroup run defers collection while a coordinator publication pends"
    );
}

#[test]
fn legacy_fence_ignores_coordinator_only_pending() {
    // Scope twin: without a cgroup run the loop keeps its
    // proceed-and-resume shape past coordinator-only pending (the
    // joint-commit path resumes the unfinished publication).
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    assert!(
        !driver.publication_pending(),
        "the legacy path still proceeds past coordinator-only pending"
    );
}

fn empty_pass_report() -> PassReport {
    PassReport {
        pass: 0,
        scanned: 1,
        maps_matched: 1,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    }
}
