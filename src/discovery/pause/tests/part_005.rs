
    #[test]
    fn terminal_cleanup_applies_validated_and_accounts_unvalidated() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.pending_records.push(record(1, 0, false));
        coordinator.unvalidated_records = 3;
        let mut io = FakeIo::default();

        coordinator.terminal_cleanup(&mut io).unwrap();

        assert_eq!(
            io.events,
            [
                "dequeue",
                "account",
                "unvalidated",
                "read",
                "remove",
                "detach"
            ]
        );
        assert_eq!(io.applied.len(), 1);
        assert_eq!(io.unvalidated_records, 3);
    }

    #[test]
    fn terminal_cleanup_reclaims_validated_record_retained_by_drain_failure() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.failure_deadline = Some(CYCLE_NS);
        let mut io = FakeIo {
            now: VecDeque::from([Ok(1), Err("post-clock".into())]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(1, 1, false))))]),
            ..FakeIo::default()
        };

        let error = coordinator.terminal_cleanup(&mut io).unwrap_err();

        assert!(error.to_string().contains("post-clock"));
        assert_eq!(io.applied.len(), 1);
        assert_eq!(io.applied[0].hook_ts_ns, 1);
        assert_eq!(io.unvalidated_records, 0);
    }

    #[test]
    fn round7_cleanup_only_failures_do_not_skip_child_safe_cleanup_or_resume_twice() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.epoch.authorization_consumed = true;
        coordinator.may_be_stopped = true;
        coordinator.pending_records.push(record(1, 0, false));
        coordinator.unvalidated_records = 2;
        let mut io = FakeIo {
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Malformed)), Ok(None), Ok(None)]),
            terminal_cleanup_results: VecDeque::from([
                Err("registry remove one".into()),
                Err("registry remove two".into()),
                Ok(()),
            ]),
            terminal_authority_pending: true,
            ..FakeIo::default()
        };

        let first = coordinator.cleanup(&mut io).unwrap_err();

        assert!(first.lifecycle());
        assert_eq!(io.applied.len(), 1);
        assert_eq!(io.unvalidated_records, 2);
        assert_eq!(
            io.events.iter().filter(|event| **event == "detach").count(),
            1
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert_eq!(
            io.events
                .iter()
                .filter(|event| **event == "discard")
                .count(),
            2
        );
        assert!(io.terminal_authority_pending);
        assert!(!coordinator.cleaned);

        coordinator.cleanup(&mut io).unwrap();
        assert_eq!(
            io.events.iter().filter(|event| **event == "detach").count(),
            2
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert_eq!(
            io.events
                .iter()
                .filter(|event| **event == "discard")
                .count(),
            3
        );
        assert!(!io.terminal_authority_pending);
        assert!(coordinator.cleaned);
    }

    #[test]
    fn held_child_is_resumed_before_any_link_detach() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.begin_attempt();
        coordinator.epoch.accepted = true;
        coordinator.may_be_stopped = true;

        let _ = coordinator.cleanup(&mut io);

        let resume = io
            .events
            .iter()
            .position(|event| *event == "resume")
            .expect("the held child must be resumed during cleanup");
        let detach = io
            .events
            .iter()
            .position(|event| *event == "detach")
            .expect("the links must detach during cleanup");
        assert!(
            resume < detach,
            "a stopped child must never wait on serialized kernel teardown: resume at {resume}, detach at {detach}"
        );
    }

    #[test]
    fn round7_reconciliation_error_still_removes_authorization_and_resumes() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.epoch.authorization_consumed = true;
        coordinator.may_be_stopped = true;
        let mut io = FakeIo {
            reconcile_results: VecDeque::from([Err("authority invariant".into())]),
            ..FakeIo::default()
        };

        let error = coordinator.cleanup(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(error.to_string().contains("authority invariant"));
        assert!(io.events.contains(&"detach"));
        assert!(io.events.contains(&"account"));
        assert!(io.events.contains(&"remove"));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert!(!coordinator.cleaned);
    }

    #[test]
    fn post_dequeue_generation_failure_latches_one_protective_resume() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        let mut io = FakeIo {
            now: VecDeque::from([Ok(1), Ok(2)]),
            queue: VecDeque::from([Ok(Some(DiscoveryItem::Record(record(1, 0, false))))]),
            same_generation_results: VecDeque::from([Err("generation".into())]),
            authorization: None,
            ..FakeIo::default()
        };

        let error = match coordinator.timed_dequeue(&mut io, Some(CYCLE_NS)) {
            Err(error) => error,
            Ok(_) => panic!("generation failure must fail after dequeue"),
        };
        assert!(coordinator.epoch.zero_candidate);
        assert!(coordinator.may_be_stopped);
        let cause = error.cause();
        coordinator
            .fail_cycle(&mut io, cause, error.message(), true)
            .unwrap_err();

        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn rejected_helper_is_one_partial_attempt_without_sigcont_or_rearm() {
        let mut io = successful_io(vec![record(10, -libc::EPERM as i64, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!io.events.contains(&"resume"));
        assert!(!coordinator.is_armed());
        assert!(!coordinator.rearming_enabled);
        assert!(!coordinator.may_be_stopped);
        assert!(!coordinator.epoch.authorization_consumed);
    }

    #[test]
    fn rejected_lifecycle_failure_applies_every_validated_record_once_without_resume() {
        let rejected = record(10, -libc::EPERM as i64, false);
        let invalid = record(20, 0, false);
        let mut io = successful_io(Vec::new());
        io.queue = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(rejected))),
            Ok(Some(DiscoveryItem::Record(invalid))),
            Ok(None),
        ]);
        io.same_generation_results = VecDeque::from([Ok(true), Ok(true), Ok(false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(io.applied.len(), 2);
        assert_eq!(io.applied[0].hook_ts_ns, 10);
        assert_eq!(io.applied[1].hook_ts_ns, 20);
        assert!(!io.events.contains(&"resume"));
    }

    #[test]
    fn rejected_helper_is_classified_before_all_timestamp_failures() {
        let cases = [
            (u64::MAX, VecDeque::new()),
            (10, VecDeque::from([Ok(CYCLE_NS + 11), Ok(CYCLE_NS + 12)])),
            (100, VecDeque::from([Ok(50), Ok(60)])),
            (10, VecDeque::from([Ok(20), Ok(19)])),
        ];
        for (timestamp, now) in cases {
            let mut io = successful_io(vec![record(timestamp, -libc::EPERM as i64, false)]);
            if !now.is_empty() {
                io.now = now;
            }
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            assert!(!io.events.contains(&"resume"));
            assert_eq!(io.authorization, None);
        }
    }

    #[test]
    fn required_failure_resumes_the_held_child_before_terminal_detach() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_apply = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        let detach = io
            .events
            .iter()
            .position(|event| *event == "detach")
            .unwrap();
        let resume = io
            .events
            .iter()
            .position(|event| *event == "resume")
            .unwrap();
        assert!(resume < detach);
        assert_eq!(
            io.events.iter().filter(|event| **event == "detach").count(),
            1
        );
    }

    #[test]
    fn real_incomplete_batch_outcome_cannot_confirm_the_pause() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.required_complete = false;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(coordinator.counters().confirmed, 0);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// An engine-incomplete cycle is a counted named gap, never the end of
    /// the pause chain: the child was resumed, so a later loader hit must
    /// be able to arm and confirm like any other cycle.
    #[test]
    fn an_engine_incomplete_cycle_rearms_for_the_next_loader_hit() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.required_complete = false;
        io.apply_outcome_diagnostic = Some(PauseDiagnostic::EngineIncompleteWithinDeadline);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(
            coordinator.rearming_enabled,
            "an incomplete cycle must not retire the pause chain"
        );
        io.fallback_now = 15;
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

        io.required_complete = true;
        io.apply_outcome_diagnostic = None;
        io.authorization = Some(PAUSE_REQUESTED);
        io.queue
            .push_back(Ok(Some(DiscoveryItem::Record(record(18, 0, false)))));
        coordinator.service(&mut io).unwrap();

        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 2,
                confirmed: 1,
                partial: 1,
                unavailable: 0,
            }
        );
        assert_eq!(coordinator.counters().status(), PauseStatus::Partial);
    }

    /// Consecutive engine-incomplete cycles must retire with a counted
    /// named gap, never spin unbounded (one per loader hit). Four straight
    /// incompletes retire the chain; the four partials stay counted.
    #[test]
    fn consecutive_engine_incomplete_cycles_retire_with_a_counted_gap() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.required_complete = false;
        io.apply_outcome_diagnostic = Some(PauseDiagnostic::EngineIncompleteWithinDeadline);

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters().partial, 1);
        assert!(
            coordinator.rearming_enabled,
            "the first incomplete re-arms"
        );

        for (cycle, ts, fallback) in [(2u64, 18u64, 15u64), (3, 26, 23), (4, 34, 31)] {
            io.fallback_now = fallback;
            assert_eq!(
                coordinator.arm(&mut io).unwrap(),
                ArmResult::Armed,
                "cycle {cycle} arms"
            );
            io.authorization = Some(PAUSE_REQUESTED);
            io.queue
                .push_back(Ok(Some(DiscoveryItem::Record(record(ts, 0, false)))));
            io.queue.push_back(Ok(None));
            io.queue.push_back(Ok(None));
            coordinator.service(&mut io).unwrap();
            assert_eq!(
                coordinator.counters().partial,
                cycle,
                "cycle {cycle} stays a counted partial"
            );
        }

        assert!(
            !coordinator.rearming_enabled,
            "the fourth consecutive incomplete retires the chain"
        );
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 4,
                confirmed: 0,
                partial: 4,
                unavailable: 0,
            }
        );
        assert_eq!(
            coordinator.engine_incomplete_retirements(),
            1,
            "the retirement is counted for the JSON report"
        );
        assert_eq!(
            coordinator.diagnostic_emit_counts,
            BTreeMap::from([(PauseDiagnostic::EngineIncompleteWithinDeadline, 4)]),
            "one stderr line per kind, counted across the streak"
        );
        assert_eq!(
            coordinator.arm(&mut io).unwrap(),
            ArmResult::Disabled,
            "a retired chain stays terminal"
        );
    }

    /// A sticky unowned EngineIncomplete must not re-arm a later
    /// non-lifecycle failure with a different cause.
    #[test]
    fn an_unowned_engine_incomplete_must_not_rearm_a_later_non_lifecycle_failure() {
        let mut io = FakeIo {
            apply_outcome_diagnostic: Some(PauseDiagnostic::EngineIncompleteWithinDeadline),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.pending_records.push(record(1, 0, false));
        coordinator.apply_unowned(&mut io, Some(100)).unwrap();
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::EngineIncompleteWithinDeadline),
            "the unowned apply sets the sticky diagnostic"
        );

        coordinator
            .fail_cycle(
                &mut io,
                PauseDiagnostic::other(PauseOtherReason::RequestWithoutRecord),
                "pause request had no discovery record",
                false,
            )
            .unwrap();

        assert!(
            !coordinator.rearming_enabled,
            "a different non-lifecycle cause must not re-arm"
        );
        assert_eq!(coordinator.counters().partial, 1);
    }

    /// `--pause always` never re-arms, even with a typed
    /// EngineIncomplete cause.
    #[test]
    fn engine_incomplete_under_always_does_not_rearm() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.begin_attempt();

        let error = coordinator
            .fail_cycle_inner(
                &mut io,
                PauseDiagnostic::EngineIncompleteWithinDeadline,
                "one or more frozen required attachments failed",
                false,
                true,
            )
            .unwrap_err();

        assert!(error.required());
        assert!(!coordinator.rearming_enabled, "Always must not re-arm");
    }

    /// Lifecycle failures never re-arm, even with a typed
    /// EngineIncomplete cause.
    #[test]
    fn engine_incomplete_with_a_lifecycle_failure_does_not_rearm() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.begin_attempt();

        let _ = coordinator
            .fail_cycle_inner(
                &mut io,
                PauseDiagnostic::other(PauseOtherReason::Cancelled),
                "pause coordination cancelled",
                true,
                true,
            )
            .unwrap_err();

        assert!(
            !coordinator.rearming_enabled,
            "a lifecycle failure must not re-arm"
        );
    }

    /// A non-incomplete failure breaks the incomplete streak, so
    /// "consecutive" stays literal: sparse incompletes never retire the
    /// chain early.
    #[test]
    fn non_incomplete_failure_resets_the_incomplete_streak() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.consecutive_engine_incomplete = 2;

        coordinator
            .fail_cycle(
                &mut io,
                PauseDiagnostic::other(PauseOtherReason::RequestWithoutRecord),
                "pause request had no discovery record",
                false,
            )
            .unwrap();

        assert_eq!(coordinator.consecutive_engine_incomplete, 0);
        assert_eq!(coordinator.counters().partial, 1);
    }

    #[test]
    fn post_release_revalidation_remains_owned_by_the_pause_ledger() {
        let mut io = FakeIo {
            authorization: None,
            revalidation_required_complete: false,
            revalidation_consumes_winner: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(io.events.first(), Some(&"revalidate"));
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.authorization, None);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1,
            "the coordinator ledger owns the consumed winner's protective resume"
        );
    }

    #[test]
    fn completed_owner_debt_preserves_an_unconsumed_successor_debt() {
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            revalidation_required_complete: false,
            revalidation_item: Some(DiscoveryItem::Record(record(1, 0, false))),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(io.revalidation_pause_owned, [true, true]);
        // The confirmed cycle's normal resume plus the cleanup removal's
        // protective resume: a hook may have won inside that removal while
        // the successor arm was live.
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2,
            "a bare successor-only debt is cleared when its ARMED state is removed"
        );
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 2,
                confirmed: 1,
                partial: 1,
                unavailable: 0,
            }
        );
        assert_eq!(io.authorization, None);
        assert!(!coordinator.is_armed());
        assert!(!coordinator.rearming_enabled);
    }

    #[test]
    fn post_release_zero_before_post_clock_failure_protectively_resumes() {
        let (result, stop_candidate_seen) = collect_owned_retirement_for_test(
            DiscoveryItem::Record(record(10, 0, false)),
            Err(anyhow::anyhow!("post-clock")),
            true,
        );
        let error = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("the injected post-dequeue clock must fail"),
        };
        assert!(stop_candidate_seen);
        let mut io = FakeIo {
            authorization: None,
            revalidation_error: Some(error),
            retirement_stop_candidate_seen: stop_candidate_seen,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.authorization, None);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn post_release_zero_before_generation_failure_protectively_resumes() {
        let (result, stop_candidate_seen) = collect_owned_retirement_for_test(
            DiscoveryItem::Record(record(10, 0, false)),
            Ok(2),
            false,
        );
        let error = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("the injected generation check must fail"),
        };
        assert!(stop_candidate_seen);
        let mut io = FakeIo {
            revalidation_error: Some(error),
            retirement_stop_candidate_seen: stop_candidate_seen,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.authorization, None);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn post_release_zero_before_classification_cancellation_protectively_resumes() {
        let (result, stop_candidate_seen) = collect_owned_retirement_for_test(
            DiscoveryItem::Record(record(10, 0, false)),
            Ok(2),
            true,
        );
        let deferred = match result {
            Err(error) => error
                .downcast::<DeferredDiscoveryItem>()
                .expect("owned revalidation must transfer the already-clocked item"),
            Ok(_) => panic!("owned revalidation must defer coordinator classification"),
        };
        assert!(stop_candidate_seen);
        let mut io = FakeIo {
            cancelled: true,
            revalidation_deferred: Some(TimedItem {
                before_ns: deferred.before_ns,
                after_ns: deferred.after_ns,
                item: deferred.item,
                terminal_batch: deferred.terminal_batch,
            }),
            retirement_stop_candidate_seen: stop_candidate_seen,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.revalidate_after_release(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(coordinator.note_cancelled_cycle());
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(io.authorization, None);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn post_release_negative_helper_is_classified_before_failure_cleanup() {
        let rejected = record(10, i64::from(-libc::EPERM), false);
        let mut io = FakeIo {
            authorization: Some(PAUSE_ARMED),
            revalidation_required_complete: false,
            revalidation_item: Some(DiscoveryItem::Record(rejected)),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(io.revalidation_pause_owned, [true, false]);
        assert_eq!(io.applied.len(), 1);
        assert_eq!(io.applied[0].send_signal_rc, rejected.send_signal_rc);
        assert_eq!(io.authorization, None);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            0,
            "a real negative helper cannot create a protective resume obligation"
        );
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(coordinator.counters().valid());
    }

    #[test]
    fn never_revalidation_uses_only_the_ordinary_retirement_route() {
        let ordinary = record(10, 0, false);
        let mut io = FakeIo {
            revalidation_required_complete: false,
            revalidation_item: Some(DiscoveryItem::Record(ordinary)),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(io.revalidation_pause_owned, [false]);
        assert_eq!(io.applied.len(), 1);
        assert_eq!(io.applied[0].send_signal_rc, ordinary.send_signal_rc);
        assert_eq!(io.events, ["revalidate"]);
        assert_eq!(io.authorization, None);
        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert!(coordinator.counters().valid());
    }

    #[test]
    fn classification_transfers_a_terminal_batch_to_its_cleanup_application() {
        let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
        let mut batch = TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        });
        batch.extend([record(10, -libc::EPERM as i64, false)]);
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());

        coordinator
            .service_deferred(
                &mut io,
                TimedItem {
                    before_ns: 1,
                    after_ns: 2,
                    item: DiscoveryItem::Record(record(10, -libc::EPERM as i64, false)),
                    terminal_batch: Some(batch),
                },
            )
            .unwrap();

        assert_eq!(io.apply_pause_owned, [false]);
        assert_eq!(io.terminal_batches.len(), 1);
        assert_eq!(io.terminal_batches[0].authority.owner, owner);
        assert_eq!(io.terminal_batches[0].record_count(), 1);
    }

    #[test]
    fn failed_classification_application_keeps_the_terminal_batch_for_retry() {
        let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
        let mut batch = TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        });
        batch.extend([record(10, -libc::EPERM as i64, false)]);
        let mut io = FakeIo {
            fail_apply: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());

        let error = coordinator
            .service_deferred(
                &mut io,
                TimedItem {
                    before_ns: 1,
                    after_ns: 2,
                    item: DiscoveryItem::Record(record(10, -libc::EPERM as i64, false)),
                    terminal_batch: Some(batch),
                },
            )
            .unwrap_err();

        assert_eq!(error.to_string(), "apply");
        assert!(io.terminal_batches.is_empty());
        assert_eq!(
            coordinator
                .terminal_batch
                .as_ref()
                .map(|batch| batch.authority.owner),
            Some(owner)
        );
    }

    /// A cycle takes the engine's terminal batch. Whatever the call does, the
    /// engine has it back afterwards: nobody else can finish it.
    #[test]
    fn no_call_leaves_the_coordinator_holding_a_terminal_batch() {
        type Call = fn(&mut PauseCoordinator, &mut FakeIo) -> bool;
        let calls: [(&str, Call); 6] = [
            ("idle service", |pause, io| pause.service(io).is_ok()),
            ("given-up cycle", |pause, io| {
                pause.armed = true;
                io.fallback_ring_loss = pause.ring_loss_baseline + 1;
                pause.service(io).is_ok() && pause.counters().partial == 1
            }),
            ("failed service", |pause, io| {
                pause.armed = true;
                io.fail_terminal_apply = true;
                io.terminal_cleanup_results
                    .push_back(Err("cleanup".into()));
                io.keeps_failed_batch = true;
                io.queue.push_back(Err("dequeue".into()));
                pause.service(io).is_err()
            }),
            ("failed cleanup", |pause, io| {
                pause.armed = true;
                io.fail_terminal_apply = true;
                io.terminal_cleanup_results
                    .push_back(Err("cleanup".into()));
                io.keeps_failed_batch = true;
                pause.cleanup(io).is_err()
            }),
            ("arm", |pause, io| pause.arm(io).is_ok()),
            ("revalidate", |pause, io| {
                pause.revalidate_after_release(io).is_ok()
            }),
        ];
        for (name, call) in calls {
            let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
            let mut io = FakeIo {
                fail_apply: true,
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
                owner,
                exports: Vec::new(),
            }));
            assert!(call(&mut coordinator, &mut io), "{name}");
            assert!(coordinator.terminal_batch.is_none(), "{name}");
            let owners: Vec<_> = io.handed_back.iter().map(|b| b.authority.owner).collect();
            assert_eq!(owners, [owner], "{name}");
        }
    }

    /// The engine refuses its batch while a hook holds the child. The pause
    /// ends: the key goes and the child runs again, in the same call.
    #[test]
    fn a_refused_hand_back_resumes_the_child() {
        let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
        let mut io = FakeIo {
            authorization: Some(PAUSE_REQUESTED),
            child_stopped: true,
            refuses_hand_back: true,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.armed = true;
        coordinator.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        }));
        let error = coordinator.arm(&mut io).unwrap_err();
        assert!(!error.lifecycle(), "the capture goes on: {error}");
        assert!(io.resumed && !io.child_stopped);
        assert_eq!(io.authorization, None);
        assert!(!coordinator.is_armed() && !coordinator.rearming_enabled);
        assert_eq!(coordinator.counters().partial, 1);
        // Later frames leave discovery to the ordinary cadence.
        for _ in 0..3 {
            assert!(matches!(coordinator.arm(&mut io), Ok(ArmResult::Disabled)));
        }
        assert_eq!(coordinator.counters().partial, 1);
    }

    fn terminal_export() -> DynamicExportIdentity {
        DynamicExportIdentity {
            object: PinnedObjectId(7),
            file_offset: 0x10,
            cookie: 1,
            abi: HookAbi::FunctionList,
        }
    }

    fn loader_record_for(context: LoaderContextId, pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LOADER;
        record.case_id = (context.get() - 1) as u8;
        record.pid_tgid = u64::from(pid) << 32;
        record
    }

    fn queued(context: LoaderContextId, pid: u32) -> Result<Option<DiscoveryItem>, anyhow::Error> {
        Ok(Some(DiscoveryItem::Record(loader_record_for(context, pid))))
    }

    /// One turn of the real production adapter over the real Engine.
    fn with_session_io<T>(
        engine: &mut Engine,
        session: &mut ScriptedSession,
        child: &OwnedChild,
        body: impl FnOnce(&mut SessionPauseIo<'_>) -> T,
    ) -> T {
        let marker = || -> Result<bool, String> { Ok(false) };
        let cancelled = || -> Result<bool, String> { Ok(false) };
        let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
        body(&mut io)
    }

    /// The real `SessionPauseIo` collector loses the ring mid-drain. Every
    /// record it already removed stays with the tombstoned authority, and the
    /// next adapter turn finishes and dispatches that exact batch once.
    #[test]
    fn an_incomplete_real_drain_retains_its_prefix_and_is_continued_through_the_adapter() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let unrelated = LoaderContextId::from_case_id(9);
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        session.dequeues.extend([
            queued(owner, child.pid()),
            Err(anyhow::anyhow!("scripted ring read failed")),
        ]);
        let mut terminal_batch = None;

        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("a failed terminal drain is loss, never a batch error")
        });

        let batch = terminal_batch
            .as_ref()
            .expect("the exact prefix stays with its authority");
        assert_eq!(
            batch.record_count(),
            1,
            "a record already off the ring stays in the retained prefix"
        );
        assert!(!batch.complete());
        assert_eq!(batch.tagged_owners(), [Some(owner)]);
        assert_eq!(batch.authority.owner, owner);
        assert_eq!(batch.authority.exports, [terminal_export()]);
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(
            engine.loader_context_state_for_test(owner),
            Some("tombstoned")
        );

        session.dequeues.push_back(queued(unrelated, child.pid()));
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the continued drain completes")
        });

        assert_eq!(
            engine.dispatched_loader_records(),
            2,
            "the continuation dispatched the whole batch exactly once"
        );
        assert!(terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    /// csf_ce5962b revert guard. The deadline a held pause hands to
    /// `SessionPauseIo::apply_batch` must be installed into the Engine's
    /// capture work budget by `apply_discovery_batch_with`; silently dropping
    /// that forward re-ships unbounded scan work while the target is frozen.
    #[test]
    fn the_held_pause_deadline_reaches_the_engine_budget_through_the_real_adapter() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, _owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        let mut terminal_batch = None;

        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), Some(u64::MAX), true, false, &mut terminal_batch)
                .expect("an empty drain under a far-future deadline applies")
        });

        assert_eq!(
            engine.installed_budget_deadline_for_test(),
            Some(u64::MAX),
            "the held-pause deadline was not forwarded into the engine's work budget"
        );
    }
