
/// F-T4-2 end to end, without BPF. A real owned child is held stopped by
/// the helper's SIGSTOP, with REQUESTED and its record queued. The real
/// coordinator is driven through one capture tick's pause step at the
/// profile default drain interval, with `since_frame = 0` (the frame has
/// just run). The scripted clock advances one idle wait per tick, and the
/// ticks span the whole 500 ms causal budget.
///
/// The first tick must service the stop: confirmed, and the child resumed
/// (the kernel's waitid says so) before hook + 500 ms on the coordinator's
/// clock. In a cascade, the next tick must service the successor as well.
/// Afterwards an idle tick costs one authorization read while the
/// successor stays armed, and nothing once the pause is disarmed. The
/// semantics around it hold. A genuinely failed cycle still resumes the
/// child and goes partial under `auto`, and collects unpaused with an
/// unavailable gap under `always`. A pending operator stop wins: the tick
/// services nothing, and
/// cleanup resumes the child and reports the stop (`auto` partial, `always`
/// refused). Under the frame-only gate every stop stayed held through all
/// the ticks and cleanup reported it unconfirmed.
///
/// Each tick also records the `(plan_changed, paused)` it hands the loop.
/// A pause batch normally changes the attach plan (a new provider). One
/// `always` stop's batch attaches nothing new, because `always` stops on
/// every load, already-attached ones included. That tick pauses without a
/// plan change, so the pair's two halves can be told apart.
#[test]
fn a_pending_pause_stop_is_serviced_between_frames_within_its_causal_deadline() {
    use crate::cli::PausePolicy::{Always, Auto};
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let budget = crate::discovery::pause::CYCLE_NS;
    let idle_wait = u64::try_from(READY_IDLE_POLL.as_nanos()).unwrap();
    let ticks = usize::try_from(budget / idle_wait).unwrap();
    let drain = PROFILE_CADENCE;
    let cases = [
        (HeldStop::One, Auto),
        (HeldStop::Cascade, Auto),
        (HeldStop::CascadeAfterFrame, Auto),
        (HeldStop::Failed, Auto),
        (HeldStop::Signalled, Auto),
        (HeldStop::One, Always),
        (HeldStop::Failed, Always),
        (HeldStop::Signalled, Always),
    ];
    let mut observed = Vec::new();
    let mut deadlines = Vec::new();
    for (case, policy) in cases {
        let mut child = spawn(sleeper.to_str().unwrap(), &[]);
        let signals = SignalState::new();
        let mut held = HeldPause {
            required_complete: case != HeldStop::Failed,
            batch_changes_plan: (case, policy) != (HeldStop::One, Always),
            successor_on_resume: matches!(case, HeldStop::Cascade | HeldStop::CascadeAfterFrame),
            ..HeldPause::default()
        };
        let mut coordinator = {
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            let mut coordinator = PauseCoordinator::preflight(policy, &child, &mut io).unwrap();
            assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
            coordinator
        };
        child.release().unwrap();
        helper_stop(&child, &mut held);
        if case == HeldStop::Signalled {
            signals.observe(libc::SIGTERM);
        }

        let idle: HeldTick = (None, false, false);
        let mut first_ticks = [idle; 2];
        let mut idle_from = None;
        let mut ended_by_pause_failure = false;
        for tick in 0..ticks {
            if tick == 2 {
                idle_from = Some((held.authorization_reads, held.dequeues));
            }
            let since_frame = if tick == 0 && case == HeldStop::CascadeAfterFrame {
                drain
            } else {
                Duration::ZERO
            };
            // A fresh adapter per tick, as the loop builds one per pass.
            held.plan_changed = false;
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            let (pass, handed) = held_pause_tick(since_frame, drain, &mut coordinator, &mut io);
            held.now_ns += idle_wait;
            let (plan_changed, paused) = handed.as_ref().map_or((false, false), |pair| *pair);
            if let Some(record) = first_ticks.get_mut(tick) {
                *record = (pass, plan_changed, paused);
            }
            if handed.is_err() {
                ended_by_pause_failure = true;
                break;
            }
        }
        let held_after_ticks = original_child_is_stopped(child.pin().pidfd().unwrap());
        let counters_after_ticks = coordinator.counters();
        let (idle_authorization_reads, idle_dequeues) = idle_from
            .map_or((0, 0), |(reads, dequeues)| {
                (held.authorization_reads - reads, held.dequeues - dequeues)
            });

        // The capture ends: `Owned::finish` runs the coordinator's cleanup.
        let cleanup = {
            held.hooks_stopped = true;
            let mut io = HeldPauseIo {
                child: &child,
                held: &mut held,
                signals: &signals,
            };
            coordinator.cleanup(&mut io)
        };
        if let Err(error) = &cleanup {
            assert!(
                error.required() && !error.lifecycle(),
                "{case:?}/{policy:?}: {error}"
            );
        }
        assert!(
            !original_child_is_stopped(child.pin().pidfd().unwrap()),
            "{case:?}/{policy:?}: the child is still held stopped after cleanup"
        );
        observed.push(HeldStopOutcome {
            case,
            policy,
            first_ticks,
            ended_by_pause_failure,
            held_after_ticks,
            counters_after_ticks,
            counters_after_cleanup: coordinator.counters(),
            cleanup_refused: cleanup.is_err(),
            resumes: held.resumes,
            idle_authorization_reads,
            idle_dequeues,
        });
        if matches!(
            case,
            HeldStop::One | HeldStop::Cascade | HeldStop::CascadeAfterFrame
        ) {
            deadlines.push((case, policy, held.hooks.clone(), held.resumed_at.clone()));
        }
        // Dropping the child kills and reaps it.
    }

    let idle: HeldTick = (None, false, false);
    let stop: HeldTick = (Some(DiscoveryPass::PendingStop), true, true);
    let confirmed = |stops| PauseCounters {
        attempts: stops,
        confirmed: stops,
        partial: 0,
        unavailable: 0,
    };
    let unconfirmed = |partial| PauseCounters {
        attempts: 1,
        confirmed: 0,
        partial,
        unavailable: 0,
    };
    let unavailable = || PauseCounters {
        attempts: 1,
        confirmed: 0,
        partial: 0,
        unavailable: 1,
    };
    let serviced = |case, policy, first_ticks, stops, idle_authorization_reads| HeldStopOutcome {
        case,
        policy,
        first_ticks,
        ended_by_pause_failure: false,
        held_after_ticks: false,
        counters_after_ticks: confirmed(stops),
        counters_after_cleanup: confirmed(stops),
        cleanup_refused: false,
        resumes: usize::try_from(stops).unwrap(),
        idle_authorization_reads,
        idle_dequeues: 0,
    };
    // Every confirmed stop keeps the owned epoch armed (GT-4), so after a
    // cascade too each idle tick reads the armed authorization once.
    let expected = [
        serviced(HeldStop::One, Auto, [stop, idle], 1, ticks - 2),
        serviced(HeldStop::Cascade, Auto, [stop, stop], 2, ticks - 2),
        serviced(
            HeldStop::CascadeAfterFrame,
            Auto,
            [(Some(DiscoveryPass::Frame), true, true), stop],
            2,
            ticks - 2,
        ),
        // The failed cycle resumes the child, counts one partial attempt
        // and retires re-arming; the capture continues.
        HeldStopOutcome {
            case: HeldStop::Failed,
            policy: Auto,
            first_ticks: [stop, idle],
            ended_by_pause_failure: false,
            held_after_ticks: false,
            counters_after_ticks: unconfirmed(1),
            counters_after_cleanup: unconfirmed(1),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        HeldStopOutcome {
            case: HeldStop::Signalled,
            policy: Auto,
            first_ticks: [idle, idle],
            ended_by_pause_failure: false,
            held_after_ticks: true,
            counters_after_ticks: PauseCounters::default(),
            counters_after_cleanup: unconfirmed(1),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        // Its batch attached nothing new: the tick pauses without a plan
        // change.
        serviced(
            HeldStop::One,
            Always,
            [(Some(DiscoveryPass::PendingStop), false, true), idle],
            1,
            ticks - 2,
        ),
        // The failed cycle resumes the child, counts one unavailable
        // attempt and collects unpaused; the capture continues.
        HeldStopOutcome {
            case: HeldStop::Failed,
            policy: Always,
            first_ticks: [(Some(DiscoveryPass::PendingStop), true, false), idle],
            ended_by_pause_failure: false,
            held_after_ticks: false,
            counters_after_ticks: unavailable(),
            counters_after_cleanup: unavailable(),
            cleanup_refused: false,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
        HeldStopOutcome {
            case: HeldStop::Signalled,
            policy: Always,
            first_ticks: [idle, idle],
            ended_by_pause_failure: false,
            held_after_ticks: true,
            counters_after_ticks: PauseCounters::default(),
            counters_after_cleanup: unconfirmed(0),
            cleanup_refused: true,
            resumes: 1,
            idle_authorization_reads: 0,
            idle_dequeues: 0,
        },
    ];
    assert_eq!(observed, expected);

    for (case, policy, hooks, resumed_at) in deadlines {
        assert_eq!(
            hooks.len(),
            resumed_at.len(),
            "{case:?}/{policy:?}: one resume per stop"
        );
        for (hook, resumed) in hooks.iter().zip(&resumed_at) {
            assert!(
                *resumed <= hook + budget,
                "{case:?}/{policy:?}: the stop hooked at {hook} ns was resumed at \
                     {resumed} ns, past its {budget} ns causal deadline"
            );
        }
    }
}

/// A stop that lands during a held `auto` cycle cancels it; that is a
/// signal end, not a capture failure. The between-frames step hands the
/// tick back — the loop then observes the stop and still writes the
/// report — instead of failing the capture. The cancelled attempt counts
/// one partial, and the child is resumed, never stranded stopped. (The
/// gate already idles a stop that lands before the cycle; this covers a
/// stop that lands during it, which the gate cannot see.)
#[test]
fn a_stop_during_a_held_auto_cycle_hands_the_tick_back_for_a_signal_end() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause {
        batch_changes_plan: true,
        ..HeldPause::default()
    };
    let mut coordinator = {
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        let mut coordinator =
            PauseCoordinator::preflight(crate::cli::PausePolicy::Auto, &child, &mut io).unwrap();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator
    };
    child.release().unwrap();
    helper_stop(&child, &mut held);
    // The operator stop lands while the child is held stopped.
    assert!(
        original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper stop must hold the child before the stop lands"
    );
    signals.observe(libc::SIGTERM);
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    let handed = pending_stop_pass(&mut coordinator, &mut io);
    let (plan_changed, paused) =
        handed.expect("a stop during the hold ends the tick, not the capture");
    assert!(!paused, "the cancelled cycle serviced nothing");
    assert_eq!(
        (plan_changed, paused),
        (held.plan_changed, false),
        "the tick reports whatever the cancelled cycle applied"
    );
    assert_eq!(
        coordinator.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the cancelled attempt counts one partial"
    );
    assert_eq!(
        coordinator.refusal(),
        None,
        "a handed-back auto cycle is a signal end, not a refusal"
    );
    assert!(
        !original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the cancelled cycle resumes the held child"
    );
    // Dropping the child kills and reaps it.
}

/// Arms a held-pause coordinator under `policy` for a freshly spawned
/// sleeper, releases the child and holds it stopped through the helper.
fn armed_and_held(
    policy: cli::PausePolicy,
    child: &mut OwnedChild,
    held: &mut HeldPause,
    signals: &SignalState,
) -> PauseCoordinator {
    let coordinator = {
        let mut io = HeldPauseIo {
            child: &*child,
            held: &mut *held,
            signals,
        };
        let mut coordinator = PauseCoordinator::preflight(policy, &*child, &mut io).unwrap();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator
    };
    child.release().unwrap();
    helper_stop(child, held);
    assert!(
        original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper stop must hold the child before the stop lands"
    );
    coordinator
}

/// The `always` twin of the held-cycle stop: a required pause keeps
/// refusing. The between-frames step fails the capture with the
/// cancellation (production still seals the report: data always), the
/// refused attempt counts one partial, and the child is resumed, never
/// stranded stopped.
#[test]
fn a_stop_during_a_held_always_cycle_still_refuses_with_the_cancellation() {
    use crate::discovery::pause::{PauseCounters, PauseRefusal};
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    let signals = SignalState::new();
    let mut held = HeldPause {
        batch_changes_plan: true,
        ..HeldPause::default()
    };
    let mut coordinator = armed_and_held(cli::PausePolicy::Always, &mut child, &mut held, &signals);
    signals.observe(libc::SIGTERM);
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    let error = pending_stop_pass(&mut coordinator, &mut io)
        .expect_err("a required pause refuses a stop during its hold");
    assert!(
        format!("{error:#}").contains("pause coordination cancelled"),
        "the refusal names the cancellation: {error:#}"
    );
    assert_eq!(
        coordinator.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the refused attempt counts one partial"
    );
    assert_eq!(
        coordinator.refusal(),
        Some(PauseRefusal::Interrupted),
        "a stop during the hold refuses as interrupted"
    );
    assert!(
        !original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the cancelled cycle resumes the held child"
    );
}

/// A stop landing in the first hold right after release (post-release
/// revalidation services a deferred stop) is the same signal end as a
/// stop during a tick's hold: under `auto` the step hands back so the
/// loop observes the stop and writes the report, counting one partial;
/// under `always` it still refuses with the cancellation. The child is
/// resumed either way.
#[test]
fn a_stop_during_the_post_release_hold_ends_auto_by_signal_and_refuses_always() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    for policy in [cli::PausePolicy::Auto, cli::PausePolicy::Always] {
        let mut child = spawn(sleeper.to_str().unwrap(), &[]);
        let signals = SignalState::new();
        let mut held = HeldPause {
            deferred_revalidation: true,
            ..HeldPause::default()
        };
        let mut coordinator = armed_and_held(policy, &mut child, &mut held, &signals);
        signals.observe(libc::SIGTERM);
        let mut io = HeldPauseIo {
            child: &child,
            held: &mut held,
            signals: &signals,
        };
        let revalidated = post_release_pass(&mut coordinator, &mut io);
        if policy == cli::PausePolicy::Auto {
            revalidated.expect("auto: a stop during the post-release hold is a signal end");
            assert_eq!(
                coordinator.counters(),
                PauseCounters {
                    attempts: 1,
                    confirmed: 0,
                    partial: 1,
                    unavailable: 0,
                },
                "auto: the cancelled attempt counts one partial"
            );
        } else {
            let error = revalidated.expect_err("always: a required pause refuses");
            assert!(
                format!("{error:#}").contains("pause coordination cancelled"),
                "always: the refusal names the cancellation: {error:#}"
            );
        }
        assert!(
            !original_child_is_stopped(child.pin().pidfd().unwrap()),
            "{policy:?}: the cancelled cycle resumes the held child"
        );
    }
}

/// Settling an owned-run pause preflight: success passes the coordinator
/// through; an `auto` failure degrades to one counted partial attempt
/// with arming disabled (the child runs free); `always` and `never`
/// failures propagate to the caller, which fails the run.
#[test]
fn auto_preflight_failure_degrades_to_one_partial_attempt() {
    use crate::discovery::pause::PauseCounters;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let child = spawn(sleeper.to_str().unwrap(), &[]);
    let mut degraded = settle_pause_preflight(
        crate::cli::PausePolicy::Auto,
        Err(anyhow::anyhow!("probe: no pidfd signal authority")),
        child.pid(),
        child.generation().get(),
    )
    .expect("auto degrades, never fails the child");
    assert_eq!(
        degraded.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the degrade counts one partial attempt"
    );
    assert_eq!(degraded.counters().status(), PauseStatus::Partial);
    let signals = SignalState::new();
    let mut held = HeldPause::default();
    let mut io = HeldPauseIo {
        child: &child,
        held: &mut held,
        signals: &signals,
    };
    assert_eq!(
        degraded.arm(&mut io).unwrap(),
        ArmResult::Disabled,
        "the degraded coordinator never arms"
    );
    assert_eq!(
        child.pin().original_exited(),
        Ok(false),
        "the child runs free, never killed by the degrade"
    );
    // Dropping the child kills and reaps it.
}

#[test]
fn non_auto_preflight_failures_propagate_to_fail_the_run() {
    for policy in [
        crate::cli::PausePolicy::Always,
        crate::cli::PausePolicy::Never,
    ] {
        match settle_pause_preflight(
            policy,
            Err(anyhow::anyhow!("probe: no pidfd signal authority")),
            7,
            9,
        ) {
            Ok(_) => panic!("{policy:?}: non-auto failures propagate"),
            Err(error) => assert!(
                format!("{error}").contains("no pidfd signal authority"),
                "{policy:?}: the cause survives: {error}"
            ),
        }
    }
}

#[test]
fn successful_preflight_passes_the_coordinator_through() {
    use crate::discovery::pause::PauseCounters;
    let through = PauseCoordinator::degraded_auto(7, 9);
    let settled = settle_pause_preflight(crate::cli::PausePolicy::Auto, Ok(through), 7, 9)
        .expect("success passes through");
    assert_eq!(
        settled.counters(),
        PauseCounters {
            attempts: 1,
            confirmed: 0,
            partial: 1,
            unavailable: 0,
        },
        "the coordinator passes through untouched"
    );
}

#[test]
fn member_stop_start_refusal_files_the_named_gap_without_counts() {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    let auto = crate::cli::PausePolicy::Auto;
    let out = start_run_member_stops_with(&mut engine, auto, || {
        Err(anyhow::anyhow!("loading the member-stop object failed"))
    });
    assert!(out.is_none());
    let skips = engine.object_skips_for_test();
    assert_eq!(skips.len(), 1);
    assert_eq!(skips[0].subject, crate::render::MEMBER_STOP_SKIP_SUBJECT);
    assert_eq!(
        skips[0].reason,
        crate::report_reasons::MEMBER_STOP_UNAVAILABLE_REASON
    );
    // Repeat filings dedupe to the one row.
    let out =
        start_run_member_stops_with(&mut engine, auto, || Err(anyhow::anyhow!("still unavailable")));
    assert!(out.is_none());
    assert_eq!(engine.object_skips_for_test().len(), 1);
}

/// `--pause never` stops nobody: the member-stop hooks never start and
/// no unavailable gap files (the option is the reason, not a failure).
/// `auto` and `always` start them.
#[test]
fn only_pause_never_skips_the_member_stop_start() {
    use crate::cli::PausePolicy;
    for (policy, starts) in [
        (PausePolicy::Never, false),
        (PausePolicy::Auto, true),
        (PausePolicy::Always, true),
    ] {
        let mut engine = crate::discovery::engine::Engine::empty_for_test();
        let started = std::cell::Cell::new(false);
        let out = start_run_member_stops_with(&mut engine, policy, || {
            started.set(true);
            Err(anyhow::anyhow!("scripted refusal"))
        });
        assert!(out.is_none());
        assert_eq!(started.get(), starts, "{policy:?}");
        // The report says so only for the operator's own choice.
        assert_eq!(engine.members_not_held(), !starts, "{policy:?}");
        assert_eq!(
            engine.object_skips_for_test().len(),
            usize::from(starts),
            "{policy:?}"
        );
    }
}

/// Module-only never starts the run-tree member-stop hooks: the start
/// closure never runs and no unavailable gap files (the mode, not a
/// load failure, is the reason).
#[test]
fn module_only_member_stop_start_never_runs() {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    engine.set_module_only_for_test(vec![std::path::PathBuf::from("/opt/p.so")]);
    let started = std::cell::Cell::new(false);
    let out = start_run_member_stops_with(&mut engine, crate::cli::PausePolicy::Auto, || {
        started.set(true);
        Err(anyhow::anyhow!("must never run in module-only mode"))
    });
    assert!(out.is_none());
    assert!(!started.get(), "member-stop hooks never started");
    assert!(!engine.members_not_held(), "no policy holds them here");
    assert!(
        engine.object_skips_for_test().is_empty(),
        "no unavailable gap: {:?}",
        engine.object_skips_for_test()
    );
}

/// SG-I7/M11: a second-SIGINT cleanup abandon reaches `main` through
/// every stop-path combinator as the typed outcome (exit 130), and the
/// error line is suppressed only when the abandon is the whole story.
#[test]
fn a_second_signal_abandon_survives_every_stop_path_combinator() {
    let interrupted = || anyhow::Error::new(crate::attach::CleanupInterrupted);
    let alone = combine_detach::<()>(Ok(()), Err(interrupted())).unwrap_err();
    assert_eq!(failure_exit_code(&alone), 130, "{alone:#}");
    assert!(failure_already_reported(&alone), "{alone:#}");
    let quiesce = finish_quiesce_error(
        anyhow!("terminal quiescence failed"),
        Ok(CaptureEnd::Signal),
        &mut (),
        |_| {},
        |_, _| Ok(()),
        |_| Ok(()),
        |_| Err(interrupted()),
    );
    let quiesce_publish_failed = finish_quiesce_error(
        anyhow!("terminal quiescence failed"),
        Ok(CaptureEnd::Signal),
        &mut (),
        |_| {},
        |_, _| Ok(()),
        |_| Err(anyhow!("seal failed")),
        |_| Err(interrupted()),
    );
    let preflight = combine_preflight_failure_with(
        anyhow!("pause preflight"),
        || Err(interrupted()),
        || Err(anyhow!("settling the child")),
    );
    for (name, error) in [
        (
            "terminal + detach",
            combine_detach::<()>(Err(anyhow!("publish failed")), Err(interrupted())).unwrap_err(),
        ),
        (
            "capture failure",
            combine_capture_failure(anyhow!("loop failed"), Ok(()), Err(interrupted())),
        ),
        (
            "capture + settle failure",
            combine_capture_failure(
                anyhow!("loop failed"),
                Err(anyhow!("settle failed")),
                Err(interrupted()),
            ),
        ),
        ("quiesce failure", quiesce),
        ("quiesce + publish failure", quiesce_publish_failed),
        ("preflight failure", preflight),
        (
            "run --pause always",
            always_wrap(
                &SignalState::new(),
                combine_capture_failure(anyhow!("loop failed"), Ok(()), Err(interrupted())),
            ),
        ),
    ] {
        assert_eq!(failure_exit_code(&error), 130, "{name}: {error:#}");
        assert!(
            !failure_already_reported(&error),
            "{name}: the primary failure still needs its line: {error:#}"
        );
        // DR-RETRO-C6-2: the abandon is named once, never repeated by
        // the typed outer context that keeps exit 130.
        assert_eq!(
            format!("{error:#}").matches("second stop signal").count(),
            1,
            "{name}: {error:#}"
        );
    }
    let ordinary = combine_detach::<()>(Ok(()), Err(anyhow!("detach failed"))).unwrap_err();
    assert_eq!(failure_exit_code(&ordinary), 1);
    assert!(!failure_already_reported(&ordinary));
}

/// The abandon's own context survives the de-duplication; only its
/// repeated text is dropped.
#[test]
fn also_failed_names_a_second_signal_abandon_once_and_keeps_its_context() {
    let secondary =
        anyhow::Error::new(crate::attach::CleanupInterrupted).context("closing 3 links");
    let combined = also_failed(anyhow!("loop failed"), secondary, "detaching");
    let rendered = format!("{combined:#}");
    assert_eq!(rendered.matches("second stop signal").count(), 1, "{rendered}");
    assert!(
        rendered.contains("detaching also failed: closing 3 links: loop failed"),
        "{rendered}"
    );
    assert_eq!(failure_exit_code(&combined), 130);
    let bare = also_failed(
        anyhow!("loop failed"),
        anyhow::Error::new(crate::attach::CleanupInterrupted),
        "detaching",
    );
    assert!(
        format!("{bare:#}").ends_with("detaching also failed: loop failed"),
        "{bare:#}"
    );
}

#[test]
fn also_failed_keeps_both_causes_in_order() {
    // WINS: one "also failed" core behind the four combine_* helpers.
    let chained = also_failed(anyhow!("primary"), anyhow!("secondary"), "cleanup");
    let rendered = format!("{chained:#}");
    assert!(
        rendered.contains("cleanup also failed: secondary"),
        "{rendered}"
    );
    assert!(rendered.contains("primary"), "{rendered}");
}

#[test]
fn capture_error_keeps_cleanup_and_settlement_context() {
    let finish = combine_finish_errors(
        Err(anyhow!("cleanup failed")),
        Err(anyhow!("settlement failed")),
    )
    .unwrap_err();
    let finish_rendered = format!("{finish:#}");
    assert!(
        finish_rendered.contains("cleanup failed"),
        "{finish_rendered}"
    );
    assert!(
        finish_rendered.contains("settlement failed"),
        "{finish_rendered}"
    );

    let error = combine_capture_failure(
        anyhow!("capture failed"),
        Err(finish),
        Err(anyhow!("detach failed")),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("capture failed"), "{rendered}");
    assert!(rendered.contains("cleanup failed"), "{rendered}");
    assert!(rendered.contains("settlement failed"), "{rendered}");
    assert!(rendered.contains("detach failed"), "{rendered}");
    let terminal = combine_detach::<()>(
        Err(anyhow!("terminal failed")),
        Err(anyhow!("detach failed")),
    );
    let terminal_rendered = format!("{:#}", terminal.unwrap_err());
    assert!(
        terminal_rendered.contains("terminal failed"),
        "{terminal_rendered}"
    );
    assert!(
        terminal_rendered.contains("detach failed"),
        "{terminal_rendered}"
    );
}

#[test]
fn drop_closes_the_barrier_and_reaps_an_unreleased_child() {
    let unreleased_pid = {
        let child = spawn("/bin/sleep", &["10"]);
        child.pid()
    };
    let invalid_handoff_pid = {
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        assert!(child.hand_off_running().is_err());
        pid
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while [unreleased_pid, invalid_handoff_pid]
        .into_iter()
        .any(|pid| std::path::Path::new(&format!("/proc/{pid}")).exists())
    {
        assert!(
            Instant::now() < deadline,
            "owned child was not reaped by drop"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// MED (forward_signal): a child that exited before the first forwarded
/// signal settles as Exited, never as a forwarding error — its pin reads
/// "no longer active", so settle reaps the natural exit instead.
#[test]
fn settle_after_signal_reaps_a_child_that_exited_first() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || child.pin.wait_ready(Some(Duration::ZERO)).unwrap(),
        "the true fixture never exited",
    );
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let outcome = settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(50))
        .expect("a pre-exited child settles as Exited, not as an error");
    assert_eq!(outcome, ChildOutcome::Exited(0));
}

#[test]
fn completed_generation_cannot_authorize_a_later_child_action() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert!(child.forward_signal(libc::SIGTERM).is_err());
    assert!(child.terminate_and_reap().is_err());
}

// ---- Slice 1b-2 error taxonomy (design §10.3) -----------------------

/// Name errors precede hazard errors: the fail-fast target check
/// refuses what is neither ELF nor script before any kernel
/// verdict is consulted, exactly as `spawn` would at the fork.
/// Scripts pass (pinned separately); a runnable ELF passes too.
#[test]
fn unrunnable_targets_are_refused_by_name_before_the_preflight() {
    let dir = tempfile::tempdir().unwrap();
    let blob = dir.path().join("blob");
    std::fs::write(&blob, "not an executable\n").unwrap();
    std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o755)).unwrap();
    let error = check_owned_target_runnable(blob.as_os_str(), &[], None).unwrap_err();
    let text = format!("{error}");
    assert!(
        text.contains("must be an ELF executable or a #! script"),
        "{text}"
    );
    assert!(check_owned_target_runnable(std::ffi::OsStr::new("/bin/true"), &[], None).is_ok());
}
