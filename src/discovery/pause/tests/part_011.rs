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

    /// The successor-install read-back pins the stopped-child proof: the
    /// child was sampled stopped with a drained queue, so no hook can have
    /// won the successor insert, and a REQUESTED read-back there is a
    /// lifecycle failure naming the consumed successor. The queue below is
    /// empty at the post-install check, so this failure comes from the
    /// read-back guard itself and nothing else.
    #[test]
    fn successor_install_readback_requested_is_lifecycle_fatal() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.authorization_results =
            VecDeque::from([Ok(Some(PAUSE_REQUESTED)), Ok(Some(PAUSE_REQUESTED))]);
        io.resume_authorization = Some(Some(PAUSE_REQUESTED));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            error.messages[0],
            "successor was consumed before prior resume"
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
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
                assert_eq!(io.stop_doubt_notes, 1, "{case}");
                assert_eq!(io.authorization, None, "{case}");
                assert_eq!(resumes(&io), 1, "{case}");
                assert!(!io.child_stopped && !io.stop_on_its_way, "{case}");
            }
        }
    }

    /// An orphan REQUESTED with no active epoch is impossible (no arm issued
    /// the key it sits under), so servicing it stays a lifecycle failure
    /// naming the orphan; the terminal cleanup still resumes the doubt.
    #[test]
    fn orphan_requested_without_epoch_is_lifecycle_fatal() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            error.messages[0],
            "REQUESTED authorization existed without an active epoch"
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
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

    /// An unarmed service whose orphan read fails stays a lifecycle failure
    /// carrying the I/O error.
    #[test]
    fn orphan_read_error_is_lifecycle_fatal() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.authorization_results = VecDeque::from([Err("orphan read".into())]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(error.messages[0], "orphan read");
    }

    /// The key vanished, reads as a value nobody writes, or cannot be
    /// deleted: each ends the capture with its cause, and each first resumes
    /// the child, since a hook may have used the key.
    #[test]
    fn a_failed_cleanup_read_or_removal_still_releases_the_child() {
        for (io, cause) in [
            (
                FakeIo::default(),
                "active pause authorization was absent",
            ),
            (
                FakeIo {
                    authorization: Some(999),
                    authorization_results: VecDeque::from([Ok(Some(PAUSE_ARMED))]),
                    ..FakeIo::default()
                },
                "unknown pause authorization state",
            ),
            (
                FakeIo {
                    authorization: Some(PAUSE_ARMED),
                    fail_remove: true,
                    ..FakeIo::default()
                },
                "remove",
            ),
        ] {
            let (mut coordinator, mut io) = failing_epoch(PausePolicy::Auto, io);

            let error = coordinator.service(&mut io).unwrap_err();

            assert!(error.lifecycle(), "{cause}");
            assert!(error.to_string().contains(cause), "{error}");
            assert!(resumes(&io) >= 1, "{cause}");
            assert_eq!(io.stop_doubt_notes, 1, "{cause}");
        }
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
        coordinator.service(&mut io).unwrap_err();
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
            assert_eq!(io.stop_doubt_notes, 1, "{policy:?}");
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
            assert_eq!(io.stop_doubt_notes, 0, "{case}: the win is certain");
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
        assert_eq!(io.stop_doubt_notes, 0);
        assert_eq!(coordinator.counters(), PauseCounters::default());
    }

    /// Without that proof the same cleanup cannot be sure, and says so.
    #[test]
    fn a_cleanup_with_running_hooks_counts_its_doubt() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(resumes(&io), 1);
        assert_eq!(io.stop_doubt_notes, 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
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
        assert_eq!(io.stop_doubt_notes, 0);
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
                // Something else continued the child behind the last sample.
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
            assert_eq!(io.stop_doubt_notes, doubts, "still stopped {still_stopped}");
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
            cancelled: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.key_issued = true;

        assert!(coordinator.service(&mut io).unwrap_err().lifecycle());
        assert!(coordinator.note_cancelled_cycle());

        assert_eq!(io.stop_doubt_notes, 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }
