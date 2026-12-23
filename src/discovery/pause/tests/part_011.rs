    fn resumes(io: &FakeIo) -> usize {
        io.events.iter().filter(|event| **event == "resume").count()
    }

    /// An armed epoch whose next service fails without a lifecycle error.
    fn failing_epoch(policy: PausePolicy, io: FakeIo) -> (PauseCoordinator, FakeIo) {
        let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;
        (
            coordinator,
            FakeIo {
                ring_losses: VecDeque::from([Ok(1)]),
                ..io
            },
        )
    }

    /// A hook that wins the arm between the map insert and the
    /// coordinator's read-back is the normal trigger of a pause cycle,
    /// not a failure: the kernel's ARMED-to-REQUESTED exchange is the
    /// only legitimate concurrent write in that window, and the service
    /// pass consumes the won stop like any other. A busy host fires a
    /// hook in that window and must not end the capture.
    #[test]
    fn arm_readback_requested_is_a_won_arm_not_a_failure() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now.push_front(Ok(5));
        io.authorization_results = VecDeque::from([Ok(Some(PAUSE_REQUESTED))]);
        io.resume_authorization = Some(None);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        // The won arm replenishes successors like any arm; the service
        // below takes the plain resume path.
        assert_eq!(coordinator.successors_left, MAX_SUCCESSORS_PER_ARM);
        coordinator.successors_left = 0;

        assert!(coordinator.is_armed());
        assert!(coordinator.rearming_enabled());
        assert!(coordinator.key_issued);
        assert_eq!(io.events, ["arm", "read"]);
        assert_eq!(io.arm_failed_notes, 0);
        assert_eq!(io.unconfirmed_notes, 0);
        // The modeled kernel exchange left REQUESTED in the map cell,
        // so the service pass below consumes the won stop.
        io.authorization = Some(PAUSE_REQUESTED);
        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    /// Re-arm twin of the won arm: a later arm (a key was already issued
    /// and the hold start already snapshotted) whose read-back is won is
    /// armed exactly like the first one, and the first arm's hold start is
    /// not moved by the re-arm's clock.
    #[test]
    fn rearm_readback_requested_is_a_won_arm_not_a_failure() {
        let mut io = FakeIo::default();
        io.now.push_front(Ok(5));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        // The epoch ended without retiring the policy: a fresh insert is
        // owed while issuance and the hold start stay from the first arm.
        coordinator.armed = false;
        io.now.push_front(Ok(50));
        io.authorization_results = VecDeque::from([Ok(Some(PAUSE_REQUESTED))]);

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        assert!(coordinator.is_armed());
        assert!(coordinator.key_issued);
        assert_eq!(coordinator.hold_start_ns, Some(5));
        assert_eq!(coordinator.successors_left, MAX_SUCCESSORS_PER_ARM);
        assert_eq!(io.events, ["arm", "read", "arm", "read"]);
        assert_eq!(io.arm_failed_notes, 0);
        assert_eq!(io.unconfirmed_notes, 0);
    }

    /// The successor's key goes out while the child is proven stopped, so
    /// nothing can win it. If it is won all the same, or its fate is unknown,
    /// the child is resumed once that hook has finished; under `auto` the
    /// capture goes on.
    #[test]
    fn a_successor_key_won_early_releases_the_child() {
        for (readback, cause) in [
            (
                Ok(Some(PAUSE_REQUESTED)),
                "successor was consumed before prior resume",
            ),
            (Ok(None), "successor was consumed before prior resume"),
            (Ok(Some(999)), "unknown state 999"),
            (Err("readback".to_string()), "readback"),
        ] {
            for policy in [PausePolicy::Auto, PausePolicy::Always] {
                let case = format!("{readback:?}/{policy:?}");
                let mut io = successful_io(vec![record(10, 0, false)]);
                io.authorization_results =
                    VecDeque::from([Ok(Some(PAUSE_REQUESTED)), readback.clone()]);
                io.arm_leaves = readback.clone().unwrap_or(Some(PAUSE_REQUESTED));
                io.child_stopped = true;
                io.stop_on_its_way = true;
                let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
                coordinator.arm_for_test();

                let result = coordinator.service(&mut io);

                assert!(!io.child_stopped && !io.stop_on_its_way, "{case}");
                assert_eq!(resumes(&io), 1, "{case}");
                assert_eq!(coordinator.counters().confirmed, 0, "{case}");
                if policy == PausePolicy::Auto {
                    result.unwrap();
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
                    assert_eq!(io.unconfirmed_notes, 1, "{case}");
                } else {
                    let error = result.unwrap_err();
                    assert!(error.lifecycle(), "{case}");
                    assert!(error.messages[0].contains(cause), "{case}: {error}");
                }
            }
        }
    }

    /// A read-back that is absent, unknown or failed leaves open whether a
    /// hook used the key. The cycle fails, the key goes and the child is
    /// resumed; the capture goes on with one counted, named gap.
    #[test]
    fn an_arm_of_unknown_fate_degrades_and_releases_the_child() {
        for readback in [Ok(None), Ok(Some(999)), Err("readback".to_string())] {
            for hides_win in [false, true] {
                let case = format!("{readback:?}/{hides_win}");
                let mut io = FakeIo::default();
                io.now.push_front(Ok(5));
                io.authorization_results = VecDeque::from([readback.clone()]);
                io.removal_hides_win = hides_win;
                let mut coordinator =
                    PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

                assert_eq!(
                    coordinator.arm(&mut io).unwrap(),
                    ArmResult::Disabled,
                    "{case}"
                );

                assert!(!coordinator.is_armed(), "{case}");
                assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
                assert_eq!(io.stop_doubts.len(), 1, "{case}");
                assert_eq!(io.authorization, None, "{case}");
                assert_eq!(resumes(&io), 1, "{case}");
                assert!(!io.child_stopped && !io.stop_on_its_way, "{case}");
            }
        }
    }

    /// A REQUESTED with no active epoch: a hook won a key that an earlier
    /// failure could not delete. The child is resumed; only a required pause
    /// ends the capture.
    #[test]
    fn a_win_without_an_epoch_releases_the_child() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.child_stopped = true;
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());

            let result = coordinator.service(&mut io);

            assert!(!io.child_stopped, "{policy:?}");
            assert_eq!(resumes(&io), 1, "{policy:?}");
            assert_eq!(io.authorization, None, "{policy:?}");
            if policy == PausePolicy::Auto {
                result.unwrap();
                assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            } else {
                let error = result.unwrap_err();
                assert!(error.lifecycle());
                assert_eq!(
                    error.messages[0],
                    "REQUESTED authorization existed without an active epoch"
                );
            }
        }
    }

    /// An unarmed service that reads anything but REQUESTED clears the stop
    /// belief and refutes the record: with no epoch, no stop can be ours.
    #[test]
    fn orphan_non_requested_read_clears_stop_belief() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.authorization = Some(PAUSE_ARMED);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        coordinator.service(&mut io).unwrap();

        assert!(!coordinator.may_be_stopped);
        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert!(!io.events.contains(&"resume"));
    }

    /// The key is missing, reads as a value nobody writes, cannot be read or
    /// cannot be deleted, met by the idle pass, by a stale or a current
    /// record, or by the cleanup of another failure. Under `auto` each
    /// resumes the child, counts one named gap and lets the capture go on; a
    /// required pause ends it.
    #[test]
    fn a_key_failure_releases_the_child_and_ends_only_a_required_pause() {
        type Break = fn(&mut FakeIo);
        let keys: [(&str, Break); 4] = [
            ("absent", |io| io.authorization = None),
            ("unknown", |io| io.authorization = Some(999)),
            ("unreadable", |io| io.fail_read = true),
            ("undeletable", |io| io.fail_remove = true),
        ];
        for (key, spoil) in keys {
            for meets in ["idle", "stale record", "record", "cleanup"] {
                for policy in [PausePolicy::Auto, PausePolicy::Always] {
                    let case = format!("{key}/{meets}/{policy:?}");
                    let mut io = FakeIo {
                        authorization: Some(PAUSE_ARMED),
                        child_stopped: true,
                        ..FakeIo::default()
                    };
                    let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
                    coordinator.arm_for_test();
                    coordinator.key_issued = true;
                    spoil(&mut io);
                    match meets {
                        "stale record" => {
                            coordinator.armed_at_ns = Some(50);
                            io.queue = VecDeque::from([Ok(Some(DiscoveryItem::Record(record(
                                10, 0, false,
                            ))))]);
                        }
                        "record" => {
                            io.queue = VecDeque::from([Ok(Some(DiscoveryItem::Record(record(
                                10, 0, false,
                            ))))]);
                        }
                        "cleanup" => io.ring_losses = VecDeque::from([Ok(1)]),
                        _ => {}
                    }
                    if key == "undeletable" && meets != "cleanup" {
                        // Only a removal meets it; the others leave the key.
                        continue;
                    }

                    let result = coordinator.service(&mut io);

                    assert!(!io.child_stopped, "{case}");
                    assert!(resumes(&io) >= 1, "{case}");
                    assert_eq!(coordinator.counters().confirmed, 0, "{case}");
                    if policy == PausePolicy::Always {
                        assert!(result.unwrap_err().lifecycle(), "{case}");
                        continue;
                    }
                    result.unwrap();
                    assert_eq!(io.stop_doubts.len(), 1, "{case}");
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
                    assert!(!coordinator.is_armed(), "{case}");
                    assert_eq!(coordinator.disarm_owed, key == "undeletable", "{case}");
                    // The next frame goes on without the pause, and retries
                    // what is owed.
                    io.fail_remove = false;
                    assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
                    assert!(!coordinator.disarm_owed, "{case}");
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
                }
            }
        }
    }

    /// A stop of the capture while the successor is armed and the child is
    /// proven stopped: no hook can have won, so nothing is doubted.
    #[test]
    fn a_cancel_while_the_child_is_held_doubts_nothing() {
        for (still_stopped, doubts) in [(true, 0), (false, 1)] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();
            coordinator.key_issued = true;
            // The first two questions come before the successor is armed.
            io.cancelled_after = Some(2);
            if !still_stopped {
                // Something else continued the child behind the last sample,
                // and one task is still stopped.
                io.child_stopped = true;
                let running = || Ok([(41, b'R'), (42, b'T')].into_iter().collect());
                io.states = VecDeque::from([
                    Ok(stopped()),
                    Ok(stopped()),
                    Ok(stopped()),
                    Ok(stopped()),
                    running(),
                ]);
            }

            let error = coordinator.service(&mut io).unwrap_err();

            assert_eq!(error.messages[0], "pause coordination cancelled");
            assert!(io.events.contains(&"arm"), "the successor was armed");
            assert_eq!(io.stop_doubts.len(), doubts, "still stopped {still_stopped}");
            assert_eq!(resumes(&io), 1);
            assert!(coordinator.note_cancelled_cycle());
            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        }
    }

    /// A cancelled cycle whose cleanup also doubts the stop is one partial
    /// attempt, not two.
    #[test]
    fn a_cancelled_cycle_with_a_doubted_stop_counts_once() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(10, 1, false))))]),
            removal_hides_win: true,
            cancelled: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;

        assert!(coordinator.service(&mut io).unwrap_err().lifecycle());
        assert!(coordinator.note_cancelled_cycle());

        assert_eq!(io.stop_doubts.len(), 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    /// A key that could not be deleted keeps the next cleanup working: once
    /// the hooks are stopped it deletes the key and releases the stop that
    /// landed on it since.
    #[test]
    fn the_final_cleanup_releases_a_stop_that_landed_after_a_failed_removal() {
        let (mut coordinator, mut io) = failing_epoch(
            PausePolicy::Auto,
            FakeIo {
                authorization: Some(PAUSE_ARMED),
                fail_remove: true,
                ..FakeIo::default()
            },
        );
        coordinator.service(&mut io).unwrap();
        io.authorization = Some(PAUSE_REQUESTED);
        io.child_stopped = true;
        io.fail_remove = false;
        io.hooks_quiet = true;

        let _ = coordinator.cleanup(&mut io);

        assert_eq!(io.authorization, None);
        assert!(!io.child_stopped);
    }

    /// A resume that failed is tried again by the terminal cleanup it leads
    /// to, and by the one at the capture's end.
    #[test]
    fn a_failed_release_is_retried_by_every_later_cleanup() {
        let (mut coordinator, mut io) = failing_epoch(
            PausePolicy::Auto,
            FakeIo {
                authorization: Some(PAUSE_REQUESTED),
                child_stopped: true,
                fail_resume: true,
                ..FakeIo::default()
            },
        );
        let error = coordinator.service(&mut io).unwrap_err();
        assert!(error.lifecycle());
        let tried = resumes(&io);
        assert!(tried >= 1);
        io.fail_resume = false;

        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(resumes(&io), tried + 1);
        assert!(!io.child_stopped);
        coordinator.cleanup(&mut io).unwrap();
        assert_eq!(resumes(&io), tried + 1, "a paid release is not repeated");
    }

    /// The stop hidden by a removal may be sent only after the removal: the
    /// release waits for the hook first. Terminal cleanup, here through a
    /// required pause, takes the same path.
    #[test]
    fn a_hidden_win_is_released_after_its_hook_finished() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let (mut coordinator, mut io) = failing_epoch(
                policy,
                FakeIo {
                    authorization: Some(PAUSE_ARMED),
                    removal_hides_win: true,
                    ..FakeIo::default()
                },
            );

            let _ = coordinator.service(&mut io);

            assert_eq!(io.hidden_wins_removed, 1, "{policy:?}");
            assert!(!io.child_stopped && !io.stop_on_its_way, "{policy:?}");
            assert_eq!(resumes(&io), 1, "{policy:?}");
            assert_eq!(io.stop_doubts.len(), 1, "{policy:?}");
            assert_eq!(coordinator.counters().confirmed, 0, "{policy:?}");
        }
    }

    /// REQUESTED was read, but its hook has not sent the stop yet: every path
    /// that withdraws the key waits for that hook before it resumes the
    /// child.
    #[test]
    fn a_seen_win_is_released_after_its_hook_finished() {
        let requested = || FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            stop_on_its_way: true,
            ..FakeIo::default()
        };
        let released = |case: &str, coordinator: &PauseCoordinator, io: &FakeIo| {
            assert!(!io.child_stopped && !io.stop_on_its_way, "{case}");
            assert!(resumes(io) >= 1, "{case}");
            assert_eq!(io.authorization, None, "{case}");
            assert_eq!(io.stop_doubts.len(), 0, "{case}: the win is certain");
            assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
        };

        // No record within the cycle's 500 ms.
        let mut io = requested();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;
        coordinator.service(&mut io).unwrap();
        released("no record", &coordinator, &io);

        // Ring loss seen by the idle pass, and then by the open cycle.
        let (mut coordinator, mut io) = failing_epoch(PausePolicy::Auto, requested());
        coordinator.service(&mut io).unwrap();
        released("idle ring loss", &coordinator, &io);
        let (mut coordinator, mut io) = failing_epoch(PausePolicy::Auto, requested());
        io.ring_losses.push_front(Ok(0));
        coordinator.service(&mut io).unwrap();
        released("cycle ring loss", &coordinator, &io);

        // The final cleanup, before any service pass.
        let mut io = requested();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;
        coordinator.cleanup(&mut io).unwrap();
        released("cleanup", &coordinator, &io);

        // A re-arm refused by a changed generation, over an old key.
        let mut io = FakeIo {
            same_generation: false,
            ..requested()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        released("refused re-arm", &coordinator, &io);
    }

    /// The accepted record of a finished cycle settles that cycle's stop, not
    /// one of the successor armed after it.
    #[test]
    fn a_successor_win_waits_for_its_own_hook() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;
        coordinator.epoch = PauseEpoch {
            authorization_consumed: true,
            accepted: true,
            successor_installed: true,
            successor_unresolved: true,
            ..PauseEpoch::default()
        };
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            child_stopped: true,
            stop_on_its_way: true,
            ..FakeIo::default()
        };

        let _ = coordinator.cleanup(&mut io);

        assert!(!io.child_stopped && !io.stop_on_its_way);
    }

    /// Without a provable wait the stop may still come, so the release stays
    /// owed and the next pass repeats it.
    #[test]
    fn a_release_before_an_unproven_hook_end_is_repeated() {
        let (mut coordinator, mut io) = failing_epoch(
            PausePolicy::Auto,
            FakeIo {
                authorization: Some(PAUSE_ARMED),
                removal_hides_win: true,
                hooks_unproven: true,
                ..FakeIo::default()
            },
        );
        coordinator.service(&mut io).unwrap();
        assert_eq!(resumes(&io), 1);
        io.stop_on_its_way = false;
        io.child_stopped = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        assert!(!io.child_stopped);
        assert_eq!(resumes(&io), 2);
        coordinator.arm(&mut io).unwrap();
        assert_eq!(resumes(&io), 2);
    }

    /// The healthy end: the capture stopped its hooks before the cleanup, so
    /// an ARMED removal is exact. No gap, no signal to the child.
    #[test]
    fn a_cleanup_after_the_hooks_stopped_doubts_nothing() {
        let mut io = FakeIo {
            hooks_quiet: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(io.authorization, None);
        assert_eq!(resumes(&io), 0);
        assert_eq!(io.stop_doubts.len(), 0);
        assert_eq!(coordinator.counters(), PauseCounters::default());
    }

    /// While hooks still run, the same cleanup waits them out and looks at the
    /// child: no stop on it means that no hook used the key. A stop, or hooks
    /// that cannot be waited for, leave the doubt.
    #[test]
    fn a_cleanup_with_running_hooks_doubts_only_what_the_child_cannot_settle() {
        for (hides_win, unproven, doubt) in [
            (false, false, None),
            (true, false, Some(StopDoubt::StopSeen)),
            (false, true, Some(StopDoubt::HooksRunning)),
        ] {
            let case = format!("hidden win {hides_win}, hooks unproven {unproven}");
            let mut io = FakeIo {
                removal_hides_win: hides_win,
                hooks_unproven: unproven,
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

            coordinator.cleanup(&mut io).unwrap();

            assert!(!io.child_stopped, "{case}");
            assert_eq!(resumes(&io), 1, "{case}");
            assert_eq!(io.stop_doubts, Vec::from_iter(doubt), "{case}");
            assert_eq!(coordinator.counters().partial, u64::from(doubt.is_some()), "{case}");
        }
    }

    /// The child's own state answers the question: running, stopped, and
    /// running again.
    #[test]
    fn a_landed_stop_shows_on_the_process() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep starts");
        let pid = child.id();
        let send = |signal| {
            // SAFETY: the unreaped child keeps its pid.
            assert_eq!(unsafe { libc::kill(pid as i32, signal) }, 0);
        };
        assert_eq!(read_stop_landed(pid), Ok(false));
        send(libc::SIGSTOP);
        // Pending or stopped: no wait is needed between the two.
        for _ in 0..1000 {
            assert_eq!(read_stop_landed(pid), Ok(true));
        }
        send(libc::SIGCONT);
        assert_eq!(read_stop_landed(pid), Ok(false));
        child.kill().expect("the child is ours");
        child.wait().expect("the child is reaped");
        assert!(read_stop_landed(pid).is_err());
    }

    /// A tracer can hide a stop, so only a child that says it has none is
    /// believed.
    #[test]
    fn a_child_that_may_be_traced_does_not_rule_a_stop_out() {
        use crate::discovery::pause::task_states::parse_untraced;
        assert!(parse_untraced("Name:\tsleep\nTracerPid:\t0\nUid:\t0\n"));
        for status in ["TracerPid:\t812\n", "TracerPid:\t\n", "Name:\tsleep\n", ""] {
            assert!(!parse_untraced(status), "{status:?}");
        }
    }

    /// A child that is gone cannot be stopped: nothing to doubt.
    #[test]
    fn an_exited_child_leaves_no_stop_doubt() {
        let mut io = FakeIo {
            original_exited: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(resumes(&io), 0);
        assert_eq!(io.stop_doubts.len(), 0);
    }
