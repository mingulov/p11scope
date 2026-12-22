
    #[test]
    fn successor_consumption_before_resume_is_lifecycle_failure_with_one_resume() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.queue
            .push_back(Ok(Some(DiscoveryItem::Record(record(20, 0, false)))));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert_eq!(io.authorization, None);
        assert_eq!(io.applied.len(), 2, "both dequeued records apply once");
    }

    #[test]
    fn cancellation_and_generation_loss_after_decode_protectively_resume() {
        for generation_lost in [false, true] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.cancelled = !generation_lost;
            io.same_generation = !generation_lost;
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
            coordinator.arm_for_test();

            let error = coordinator.service(&mut io).unwrap_err();

            assert!(error.lifecycle());
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1
            );
            assert_eq!(io.authorization, None);
        }
    }

    #[test]
    fn ordinary_auto_failures_are_sticky_and_disable_rearming_after_safe_resume() {
        for failure in ["tasks", "changed", "attach"] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            if failure == "changed" {
                // A changed task set fails at once, inside the deadline.
                io.states = VecDeque::from([Ok([(41, b'T'), (43, b'T')].into_iter().collect())]);
            } else if failure == "tasks" {
                // A thread that never reaches the stop: the first sample now
                // re-samples until the stop deadline (ruling PT-3) and then
                // ends on the deadline message (ruling PT-7), an ordinary
                // failure all the same.
                let running: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
                io.states = std::iter::repeat_with(|| Ok(running.clone()))
                    .take(2_000)
                    .collect();
            } else {
                io.fail_apply = true;
            }
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            assert!(!coordinator.rearming_enabled());
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1
            );
            assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        }
    }

    #[test]
    fn malformed_status_duplicate_and_unaccounted_records_all_fail_finitely() {
        let mut wrong_pid = record(20, COALESCED_NO_HELPER_RC, true);
        wrong_pid.pid_tgid = 43u64 << 32;
        for records in [
            vec![record(10, 0, false), record(20, 0, false)],
            vec![record(10, 0, false), wrong_pid],
            vec![
                record(10, 0, false),
                record(20, COALESCED_NO_HELPER_RC, false),
            ],
            vec![
                record(5, COALESCED_NO_HELPER_RC, true),
                record(20, COALESCED_NO_HELPER_RC, true),
            ],
        ] {
            let mut io = successful_io(records);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            assert_eq!(io.applied.len(), 2, "each dequeued record applies once");
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1
            );
        }

        let mut marker = successful_io(vec![record(10, 0, false)]);
        marker.marker = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut marker).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            marker
                .events
                .iter()
                .filter(|event| **event == "resume")
                .count(),
            1
        );
    }

    #[test]
    fn first_pre_resume_check_applies_its_unexpected_record_once() {
        let first = record(10, 0, false);
        let unexpected = record(20, 0, false);
        let mut io = successful_io(Vec::new());
        io.queue = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(first))),
            Ok(None),
            Ok(Some(DiscoveryItem::Record(unexpected))),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(io.applied.len(), 2);
        assert_eq!(io.applied[0].hook_ts_ns, 10);
        assert_eq!(io.applied[1].hook_ts_ns, 20);
    }

    #[test]
    fn resume_failure_is_lifecycle_error_and_every_cleanup_retries_it() {
        let mut io = successful_io(vec![
            record(10, 0, false),
            record(20, COALESCED_NO_HELPER_RC, true),
        ]);
        io.fail_resume = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();
        assert!(error.lifecycle());
        assert_eq!(resumes(&io), 2);
        let _ = coordinator.cleanup(&mut io);
        assert_eq!(resumes(&io), 3);

        let mut protective = successful_io(vec![record(10, COALESCED_NO_HELPER_RC, false)]);
        protective.fail_resume = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut protective).unwrap_err();
        assert!(error.lifecycle());
        assert_eq!(coordinator.counters().partial, 0);
        assert_eq!(resumes(&protective), 2);
        let _ = coordinator.cleanup(&mut protective);
        assert_eq!(resumes(&protective), 3);
    }

    #[test]
    fn reservation_loss_is_one_finite_unstopped_auto_attempt() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            fallback_ring_loss: 1,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        // No win was modeled, but the cleanup removal cannot prove none hid
        // between its lookup and its delete, so it protectively resumes.
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert!(!coordinator.rearming_enabled());
    }

    #[test]
    fn empty_outer_tick_then_bounded_winner_confirms() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            queue: VecDeque::from([
                Ok(None),
                Ok(Some(DiscoveryItem::Record(record(4, 0, false)))),
                Ok(None),
                Ok(None),
            ]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    #[test]
    fn requested_empty_tick_is_bounded_auto_partial_with_one_protective_resume() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled());
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn requested_empty_tick_is_required_always_cleanup() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        assert_eq!(coordinator.counters().partial, 0);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn armed_empty_tick_has_no_attempt_or_resume() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert!(!io.events.contains(&"resume"));
    }

    #[test]
    fn armed_empty_tick_then_requested_tick_never_leaves_request_unresolved() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();
        io.authorization = Some(PAUSE_REQUESTED);
        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn requested_empty_tick_authorization_error_is_lifecycle_fatal() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            fail_read: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(coordinator.counters().partial, 0);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn armed_absent_or_unknown_authorization_is_lifecycle_and_releases_the_child() {
        for authorization in [None, Some(999)] {
            let mut io = FakeIo {
                authorization,
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            let error = coordinator.service(&mut io).unwrap_err();

            assert!(error.lifecycle(), "authorization {authorization:?}");
            assert_eq!(
                coordinator.counters().partial,
                1,
                "authorization {authorization:?}"
            );
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1,
                "authorization {authorization:?}"
            );
        }
    }

    #[test]
    fn requested_empty_tick_cancellation_is_lifecycle_fatal_and_resumes_once() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            cancelled: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(coordinator.counters().partial, 0);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn requested_empty_tick_ring_loss_is_a_bounded_partial_with_one_resume() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            ring_losses: VecDeque::from([Ok(0), Ok(1)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// Failure-twin interleaving: a hook wins between the removal's map
    /// lookup and its delete, so the cleanup deletes a won REQUESTED while
    /// observing ARMED. The child is stopped with no recorded win; the
    /// cleanup must protectively resume it and file the usual partial gap
    /// instead of wedging the child while the capture continues unpaused.
    #[test]
    fn fail_cleanup_removal_hiding_a_won_stop_is_protectively_resumed() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            ring_losses: VecDeque::from([Ok(1)]),
            removal_hides_win: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(io.hidden_wins_removed, 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(io.events.contains(&"remove"));
        assert!(io.resumed);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// Healthy twin: the same cleanup with a genuinely clean ARMED removal
    /// cannot distinguish itself from the hidden-win twin above — the win, if
    /// any, is already deleted — so it takes the same protective resume. On a
    /// running child the SIGCONT is a harmless no-op; the gap stays the usual
    /// single partial.
    #[test]
    fn fail_cleanup_removal_of_clean_arm_is_protectively_resumed() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            ring_losses: VecDeque::from([Ok(1)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(io.hidden_wins_removed, 0);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(io.resumed);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn first_authorization_read_error_removes_and_releases_the_child() {
        let mut io = FakeIo {
            authorization_results: VecDeque::from([Err("first read".into()), Ok(None)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(io.events.contains(&"remove"));
        assert_eq!(resumes(&io), 1);
    }

    #[test]
    fn requested_debt_survives_later_auth_error_with_one_resume() {
        let mut io = FakeIo {
            authorization_results: VecDeque::from([
                Ok(Some(PAUSE_REQUESTED)),
                Err("later read".into()),
                Ok(None),
            ]),
            ring_losses: VecDeque::from([Ok(0), Ok(1)]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn unknown_or_unreadable_auth_releases_the_child_once_even_after_ring_loss() {
        for authorization in [Ok(Some(999)), Err("read".into())] {
            let mut io = FakeIo {
                authorization_results: VecDeque::from([
                    authorization.clone(),
                    authorization.clone(),
                ]),
                ring_losses: VecDeque::from([Ok(1)]),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            let error = coordinator.service(&mut io).unwrap_err();

            assert!(error.lifecycle(), "authorization {authorization:?}");
            assert_eq!(resumes(&io), 1, "authorization {authorization:?}");
        }
    }

    #[test]
    fn unknown_or_absent_auth_after_requested_debt_resumes_once() {
        for authorization in [Ok(Some(999)), Ok(None), Err("read".into())] {
            let mut io = FakeIo {
                authorization_results: VecDeque::from([
                    Ok(Some(PAUSE_REQUESTED)),
                    authorization.clone(),
                    Ok(None),
                ]),
                ring_losses: VecDeque::from([Ok(0), Ok(1)]),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            let error = coordinator.service(&mut io).unwrap_err();
            assert!(error.lifecycle(), "authorization {authorization:?}");
            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1,
                "authorization {authorization:?}"
            );
        }
    }

    #[test]
    fn stale_record_is_applied_then_winner_uses_the_same_request_deadline() {
        let stale = record(4, 0, false);
        let winner = record(6, 0, false);
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            queue: VecDeque::from([
                Ok(None),
                Ok(Some(DiscoveryItem::Record(stale))),
                Ok(Some(DiscoveryItem::Record(winner))),
                Ok(None),
                Ok(None),
            ]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(5);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(io.applied.len(), 2);
        assert_eq!(io.applied[0].hook_ts_ns, 4);
        assert_eq!(io.applied[1].hook_ts_ns, 6);
        assert_eq!(io.apply_pause_owned, [false, true]);
        assert_eq!(io.apply_deadlines, [Some(CYCLE_NS + 3), Some(CYCLE_NS + 3)]);
    }

    #[test]
    fn armed_stale_record_rereads_requested_after_bounded_apply() {
        let stale = record(1, 0, false);
        let winner = record(4, 0, false);
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            authorization_results: VecDeque::from([
                Ok(Some(PAUSE_ARMED)),
                Ok(Some(PAUSE_REQUESTED)),
                Ok(Some(PAUSE_REQUESTED)),
            ]),
            queue: VecDeque::from([
                Ok(Some(DiscoveryItem::Record(stale))),
                Ok(Some(DiscoveryItem::Record(winner))),
                Ok(None),
                Ok(None),
            ]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(3);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(io.apply_pause_owned, [false, true]);
        assert_eq!(io.apply_deadlines, [Some(CYCLE_NS + 2), Some(CYCLE_NS + 2)]);
    }

    #[test]
    fn stale_records_until_exact_deadline_resume_once_without_extension() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            queue: VecDeque::from([
                Ok(None),
                Ok(Some(DiscoveryItem::Record(record(9, 0, false)))),
                Ok(None),
            ]),
            now: VecDeque::from([
                Ok(0),
                Ok(0),
                Ok(0),
                Ok(CYCLE_NS - 1),
                Ok(CYCLE_NS - 1),
                Ok(CYCLE_NS),
                Ok(CYCLE_NS),
            ]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(10);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn stale_record_application_failure_resumes_once() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            queue: VecDeque::from([
                Ok(None),
                Ok(Some(DiscoveryItem::Record(record(9, 0, false)))),
            ]),
            fail_apply: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(10);

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn stale_record_apply_failure_with_armed_readback_counts_its_attempt() {
        // The field order (`service_received` -> `fail_cycle` ->
        // `finish_nonconfirmed` with no open attempt): an armed epoch
        // dequeues a stale record while the authorization still reads
        // ARMED, and the bounded unowned apply fails. The partial must
        // close an attempt, not outrun the attempt count.
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(9, 0, false))))]),
            fail_apply: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(10);

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    #[test]
    fn stale_record_apply_failure_keeps_its_apply_diagnostic() {
        // Opening the attempt for a failed stale-record apply must not clear
        // the category that apply recorded.
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(9, 0, false))))]),
            fail_apply: true,
            apply_error_diagnostic: Some(PauseDiagnostic::DeadlineDuringEngineApply),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.armed_at_ns = Some(10);

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("[pause_diag=deadline_during_engine_apply]"),
            "{error}"
        );
    }

    #[test]
    fn unaccounted_record_counts_its_attempt() {
        // Same defect class: a record for another pid fails the cycle
        // before any attempt opens, so the partial must open one first.
        let mut foreign = record(9, 0, false);
        foreign.pid_tgid = 42u64 << 32;
        let mut io = FakeIo {
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(foreign)))]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    #[test]
    fn stopped_sample_retries_a_lagging_stop_then_confirms() {
        // Under host load SIGSTOP delivery lags the record: the first
        // sample sees a running task for a stop that is still landing.
        // The cycle must poll within its unchanged deadline, not fail it.
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let lagging: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from([
            Ok(lagging),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    #[test]
    fn stopped_sample_stops_polling_at_the_cycle_deadline() {
        // A stop that never lands must not spin past its deadline: two
        // running polls, then the clock crosses the cycle deadline.
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5), Ok(10), Ok(11), Ok(12), Ok(13), Ok(u64::MAX)]);
        let lagging: BTreeMap<u32, u8> = [(41, b'R'), (42, b'R')].into_iter().collect();
        io.states = VecDeque::from([Ok(lagging.clone()), Ok(lagging.clone()), Ok(lagging)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.state_reads, 3);
    }

    #[test]
    fn stopped_sample_fails_fast_on_exited_tasks() {
        // A zombie never becomes stopped: no polling, one read, partial.
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let zombie: BTreeMap<u32, u8> = [(41, b'Z'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from([Ok(zombie)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.state_reads, 1);
    }

    #[test]
    fn stopped_sample_fails_fast_on_changed_task_set() {
        // A forked task is a real change, not lag: no polling either.
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let forked: BTreeMap<u32, u8> = [(41, b'T'), (43, b'T')].into_iter().collect();
        io.states = VecDeque::from([Ok(forked)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.state_reads, 1);
    }

    #[test]
    fn post_insert_map_read_failure_refuses_a_required_pause_and_releases_the_child() {
        let mut io = FakeIo {
            authorization_results: VecDeque::from([
                Err("post-insert read".into()),
                Ok(Some(PAUSE_ARMED)),
            ]),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());

        let error = coordinator.arm(&mut io).unwrap_err();

        assert!(error.required() && !error.lifecycle());
        assert_eq!(io.authorization, None);
        // No REQUESTED was ever observed, but the terminal removal cannot
        // prove no hook won inside it, so it protectively resumes.
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn deadline_checks_wrap_future_and_after_dequeue_fail_without_reset() {
        let mut late = successful_io(vec![record(10, 0, false)]);
        late.now = VecDeque::from([Ok(10), Ok(CYCLE_NS + 11)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut late).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(coordinator.status(), PauseStatus::Partial);
        assert_eq!(
            late.events
                .iter()
                .filter(|event| **event == "resume")
                .count(),
            1
        );

        let mut overflow = successful_io(vec![record(u64::MAX, 0, false)]);
        let mut required = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        required.arm_for_test();
        let error = required.service(&mut overflow).unwrap_err();
        assert!(error.required());
    }

    #[test]
    fn timed_dequeue_distinguishes_deadline_from_clock_queue_and_generation_failures() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        let mut deadline = FakeIo {
            now: VecDeque::from([Ok(CYCLE_NS + 1)]),
            ..FakeIo::default()
        };
        assert!(matches!(
            coordinator.timed_dequeue(&mut deadline, Some(CYCLE_NS)),
            Err(TimedDequeueError::Deadline(_))
        ));

        let mut clock = FakeIo {
            now: VecDeque::from([Err("clock".into())]),
            ..FakeIo::default()
        };
        assert!(matches!(
            coordinator.timed_dequeue(&mut clock, Some(CYCLE_NS)),
            Err(TimedDequeueError::Failure(_))
        ));

        let mut queue = FakeIo {
            now: VecDeque::from([Ok(0)]),
            queue: VecDeque::from([Err("queue".into())]),
            ..FakeIo::default()
        };
        assert!(matches!(
            coordinator.timed_dequeue(&mut queue, Some(CYCLE_NS)),
            Err(TimedDequeueError::Failure(_))
        ));

        let mut generation = FakeIo {
            now: VecDeque::from([Ok(0), Ok(0)]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(0, 0, false))))]),
            same_generation_results: VecDeque::from([Ok(false)]),
            ..FakeIo::default()
        };
        assert!(matches!(
            coordinator.timed_dequeue(&mut generation, Some(CYCLE_NS)),
            Err(TimedDequeueError::Failure(_))
        ));
    }

    #[test]
    fn timed_dequeue_sinks_validated_records_and_counts_changed_generation_once() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut clock = FakeIo {
            now: VecDeque::from([Ok(1), Err("post-clock".into())]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(1, 0, false))))]),
            ..FakeIo::default()
        };
        let error = match coordinator.timed_dequeue(&mut clock, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("post-clock failure must retain the removed record"),
        };
        assert!(error.lifecycle());
        assert!(matches!(error, TimedDequeueError::Failure(_)));
        assert_eq!(coordinator.pending_records.len(), 1);
        assert_eq!(coordinator.unvalidated_records, 0);

        let mut changed = FakeIo {
            now: VecDeque::from([Ok(1), Ok(2)]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(2, 0, false))))]),
            same_generation_results: VecDeque::from([Ok(false)]),
            ..FakeIo::default()
        };
        let error = match coordinator.timed_dequeue(&mut changed, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("generation change must reject the removed record"),
        };
        assert!(matches!(error, TimedDequeueError::Failure(_)));
        assert_eq!(coordinator.pending_records.len(), 1);
        assert_eq!(coordinator.unvalidated_records, 1);
    }

    #[test]
    fn direct_generation_loss_precedes_a_coincident_deadline() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            now: VecDeque::from([Ok(1), Ok(CYCLE_NS + 1)]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(1, 0, false))))]),
            same_generation_results: VecDeque::from([Ok(false)]),
            ..FakeIo::default()
        };

        let error = match coordinator.timed_dequeue(&mut io, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("generation loss must fail the direct dequeue"),
        };

        assert!(matches!(&error, TimedDequeueError::Failure(_)));
        assert!(error.message().contains("generation changed"));
        assert!(coordinator.pending_records.is_empty());
        assert_eq!(coordinator.unvalidated_records, 1);
    }

    #[test]
    fn unvalidated_record_is_counted_only_by_terminal_cleanup() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            now: VecDeque::from([Ok(1), Ok(2)]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(2, 0, false))))]),
            same_generation_results: VecDeque::from([Err("generation".into())]),
            ..FakeIo::default()
        };
        let error = match coordinator.timed_dequeue(&mut io, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("generation read failure must reject the removed record"),
        };
        assert!(matches!(error, TimedDequeueError::Failure(_)));

        coordinator.terminal_cleanup(&mut io).unwrap();

        assert!(io.applied.is_empty());
        assert_eq!(io.apply_pause_owned, [false]);
        assert_eq!(io.unvalidated_records, 1);
        assert_eq!(coordinator.counters().confirmed, 0);
    }
