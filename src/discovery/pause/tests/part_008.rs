
    /// G4 (latent): the unserviced-stop classification survives a failed
    /// cleanup. The first cleanup opens the attempt (unserviced stop
    /// discovered) but fails on a detach error; the retry succeeds. The
    /// successful cleanup must still close the owner unconfirmed — `auto`
    /// counts it partial with its diagnostic, `always` refuses — instead of
    /// losing the classification to the attempt-open transition.
    #[test]
    fn a_failed_cleanup_retry_keeps_the_unserviced_stop_classification() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = FakeIo {
                queue: VecDeque::from([
                    Ok(Some(DiscoveryItem::Record(record(10, 0, false)))),
                    Ok(None),
                ]),
                authorization: Some(PAUSE_REQUESTED),
                fail_detach: true,
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.arm_for_test();

            let first = coordinator.cleanup(&mut io).unwrap_err();
            assert!(
                first.lifecycle(),
                "{policy:?}: the detach failure is lifecycle"
            );
            assert_eq!(
                coordinator.counters().attempts,
                1,
                "{policy:?}: the failed cleanup opened the owner"
            );
            assert!(!coordinator.cleaned, "{policy:?}");

            io.fail_detach = false;
            let result = coordinator.cleanup(&mut io);

            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                1,
                "{policy:?}: the retry must not resume twice"
            );
            assert!(coordinator.cleaned, "{policy:?}");
            assert_eq!(coordinator.counters().confirmed, 0, "{policy:?}");
            match policy {
                PausePolicy::Auto => {
                    result.expect("an auto owner that never confirmed is a partial attempt");
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1));
                    assert_eq!(coordinator.counters().status(), PauseStatus::Partial);
                }
                PausePolicy::Always => {
                    let error = result.expect_err("always never reports an unconfirmed stop");
                    assert!(error.required(), "{error}");
                    assert!(!error.lifecycle(), "{error}");
                    assert_eq!(
                        error.to_string(),
                        format!("{MSG_UNSERVICED_AT_CLEANUP} [pause_diag=other_auto_nonconfirmed]")
                    );
                }
                PausePolicy::Never => unreachable!(),
            }
        }
    }

    /// The same unserviced owner when the kernel consumes the arm between
    /// cleanup's authorization read (ARMED, no owner yet) and its removal
    /// (which returns REQUESTED). The removal opens the owner. Cleanup still
    /// resumes the child once, and the owner closes unconfirmed.
    #[test]
    fn a_stop_consumed_between_the_cleanup_read_and_its_removal_is_reported() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = FakeIo {
                authorization: Some(PAUSE_REQUESTED),
                authorization_results: VecDeque::from([Ok(Some(PAUSE_ARMED))]),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.arm_for_test();

            let result = coordinator.cleanup(&mut io);

            assert_eq!(
                io.events,
                ["dequeue", "account", "read", "remove", "resume", "detach"],
                "{policy:?}: the removal's REQUESTED still earns one resume"
            );
            assert_eq!(io.authorization, None, "{policy:?}");
            assert_eq!(coordinator.counters().attempts, 1, "{policy:?}");
            assert_eq!(coordinator.counters().confirmed, 0, "{policy:?}");
            match policy {
                PausePolicy::Auto => {
                    result.expect("an auto owner opened by the removal is partial");
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1));
                }
                PausePolicy::Always => {
                    let error = result.expect_err("always never reports an unconfirmed stop");
                    assert!(error.required() && !error.lifecycle(), "{error}");
                }
                PausePolicy::Never => unreachable!(),
            }
        }
    }

    /// A confirmed cycle installs its one successor, the kernel consumes the
    /// successor, and the capture ends before any tick services it. The
    /// first owner stays confirmed. The successor's owner, opened by cleanup,
    /// closes unconfirmed after cleanup's one protective resume. `auto` ends
    /// `{attempts 2, confirmed 1, partial 1}`; `always` refuses.
    #[test]
    fn a_successor_consumed_after_a_confirmed_cycle_is_reported_at_shutdown() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.arm_for_test();
            coordinator.service(&mut io).unwrap();
            assert!(coordinator.is_armed(), "{policy:?}: the successor is armed");
            assert_eq!(io.authorization, Some(PAUSE_ARMED), "{policy:?}");
            assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));

            io.authorization = Some(PAUSE_REQUESTED);
            let successor = record(io.fallback_now, 0, false);
            io.queue
                .extend([Ok(Some(DiscoveryItem::Record(successor))), Ok(None)]);
            let result = coordinator.cleanup(&mut io);

            assert_eq!(
                io.events.iter().filter(|event| **event == "resume").count(),
                2,
                "{policy:?}: the cycle's resume, then cleanup's protective resume"
            );
            assert_eq!(io.authorization, None, "{policy:?}");
            match policy {
                PausePolicy::Auto => {
                    result.expect("the unserviced successor is an auto partial");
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
                PausePolicy::Always => {
                    let error = result.expect_err("always never reports an unconfirmed stop");
                    assert!(error.required() && !error.lifecycle(), "{error}");
                    assert_eq!(
                        coordinator.counters(),
                        PauseCounters {
                            attempts: 2,
                            confirmed: 1,
                            partial: 0,
                            unavailable: 0,
                        }
                    );
                }
                PausePolicy::Never => unreachable!(),
            }
        }
    }

    #[test]
    fn counters_obey_the_exact_lattice_and_partial_is_sticky() {
        for counters in [
            PauseCounters::default(),
            PauseCounters::confirmed(1),
            PauseCounters::partial(1),
            PauseCounters {
                attempts: 2,
                confirmed: 1,
                partial: 1,
                unavailable: 0,
            },
            PauseCounters {
                attempts: 1,
                confirmed: 0,
                partial: 0,
                unavailable: 1,
            },
        ] {
            assert_eq!(
                counters.confirmed + counters.partial + counters.unavailable,
                counters.attempts
            );
            assert_eq!(
                counters.status(),
                match (counters.attempts, counters.partial, counters.unavailable) {
                    (0, _, _) => PauseStatus::None,
                    (_, 0, 0) => PauseStatus::Sigstop,
                    _ => PauseStatus::Partial,
                }
            );
        }
    }

    #[test]
    fn pause_diagnostics_render_one_bounded_line_each() {
        let cases = [
            (
                PauseDiagnostic::ArmFailedBeforeEpoch,
                "arm_failed_before_epoch",
            ),
            (
                PauseDiagnostic::PostReleaseRevalidationIncomplete,
                "post_release_revalidation_incomplete",
            ),
            (
                PauseDiagnostic::PauseHelperRejected,
                "pause_helper_rejected",
            ),
            (
                PauseDiagnostic::DeadlineBeforeEngineApply,
                "deadline_before_engine_apply",
            ),
            (
                PauseDiagnostic::DeadlineDuringEngineApply,
                "deadline_during_engine_apply",
            ),
            (
                PauseDiagnostic::EngineIncompleteWithinDeadline,
                "engine_incomplete_within_deadline",
            ),
            (
                PauseDiagnostic::NestedCollectorDeadline,
                "nested_collector_deadline",
            ),
            (PauseDiagnostic::LaterPauseBoundary, "later_pause_boundary"),
            (
                PauseDiagnostic::OtherAutoNonconfirmed,
                "other_auto_nonconfirmed",
            ),
        ];
        for (diagnostic, token) in cases {
            let line = render_pause_diagnostic(diagnostic);
            assert_eq!(
                line,
                format!("p11scope: pause: partial [pause_diag={token}]"),
                "every diagnostic has one exact bounded rendering"
            );
            assert_eq!(line.matches("pause_diag=").count(), 1);
        }
    }

    #[test]
    fn incomplete_retirement_renders_once_with_a_count() {
        assert_eq!(
            render_pause_incomplete_retirement(4),
            "p11scope: pause: partial [pause_diag=engine_incomplete_within_deadline] \
             (retired after 4 consecutive incomplete cycles)"
        );
    }

    #[test]
    fn pause_diagnostic_message_mapping_is_exact_and_unknown_is_fallback() {
        assert_eq!(
            diagnostic_for_message(MSG_ARM_FAILED),
            Some(PauseDiagnostic::ArmFailedBeforeEpoch)
        );
        assert_eq!(
            diagnostic_for_message(MSG_POST_RELEASE_REVALIDATION_INCOMPLETE),
            Some(PauseDiagnostic::PostReleaseRevalidationIncomplete)
        );
        assert_eq!(
            diagnostic_for_message(MSG_PAUSE_HELPER_REJECTED),
            Some(PauseDiagnostic::PauseHelperRejected)
        );
        assert_eq!(
            diagnostic_for_message(MSG_NESTED_DEADLINE_BEFORE),
            Some(PauseDiagnostic::NestedCollectorDeadline)
        );
        assert_eq!(
            diagnostic_for_message(MSG_NESTED_DEADLINE_AFTER),
            Some(PauseDiagnostic::NestedCollectorDeadline)
        );
        assert_eq!(
            diagnostic_for_message("not a recognized pause message"),
            None
        );
        for message in [
            MSG_DEADLINE_BEFORE_DEQUEUE,
            MSG_DEADLINE_AFTER_DEQUEUE,
            MSG_PAUSE_CONFIRMATION_DEADLINE,
            MSG_PAUSE_RESUME_DEADLINE,
            MSG_PAUSE_CAUSAL_DEADLINE,
            MSG_COALESCED_RECORD_DEADLINE,
        ] {
            assert_eq!(
                diagnostic_for_message(message),
                Some(PauseDiagnostic::LaterPauseBoundary)
            );
        }
    }

    #[test]
    fn apply_diagnostic_precedence_requires_strict_deadline_crossing() {
        assert_eq!(
            classify_apply_diagnostic(Some(101), Some(102), Some(100), true, false),
            Some(PauseDiagnostic::DeadlineBeforeEngineApply)
        );
        assert_eq!(
            classify_apply_diagnostic(Some(100), Some(101), Some(100), true, false),
            Some(PauseDiagnostic::DeadlineDuringEngineApply)
        );
        assert_eq!(
            classify_apply_diagnostic(Some(100), Some(100), Some(100), false, false),
            Some(PauseDiagnostic::EngineIncompleteWithinDeadline)
        );
        assert_eq!(
            classify_apply_diagnostic(Some(100), Some(101), Some(100), true, true,),
            Some(PauseDiagnostic::NestedCollectorDeadline)
        );
        assert_eq!(
            classify_apply_diagnostic(None, None, Some(100), false, false),
            None
        );
        assert_eq!(
            classify_apply_diagnostic(Some(100), Some(101), None, false, false),
            None
        );
        assert_eq!(
            classify_apply_diagnostic(Some(100), Some(100), Some(100), true, false),
            None
        );
    }

    #[test]
    fn coordinator_diagnostic_is_first_cause_and_clears_on_emission() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.begin_attempt();
        coordinator.set_diagnostic(PauseDiagnostic::LaterPauseBoundary);
        coordinator.set_diagnostic(PauseDiagnostic::PauseHelperRejected);
        assert_eq!(
            coordinator.pending_diagnostic,
            Some(PauseDiagnostic::LaterPauseBoundary)
        );
        assert_eq!(
            coordinator.emit_partial_diagnostic(),
            "p11scope: pause: partial [pause_diag=later_pause_boundary]"
        );
        assert_eq!(coordinator.pending_diagnostic, None);
        coordinator.attempt_open = false;
        coordinator.begin_attempt();
        assert_eq!(coordinator.pending_diagnostic, None);
    }

    fn exec_record_for(pid: u32) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_EXEC;
        record.pid_tgid = u64::from(pid) << 32;
        record.hook_ts_ns = u64::MAX;
        record
    }

    /// One retiring harness: a live child, its retiring engine and owner,
    /// and a session authorizing loader records with the terminal export.
    fn pause_credit_harness() -> (OwnedChild, Engine, LoaderContextId, ScriptedSession) {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        (child, engine, owner, session)
    }

    /// H5 storage: pause and terminal-return batches use the same shared
    /// credits. The real adapter dequeues owned records (malformed counted
    /// beside them), applies a nonempty paused batch to completion with
    /// and without a deadline, returns an error prefix with its original
    /// owner/exports/timestamps, restores it move-only and dispatches
    /// every record exactly once. One predispatch retry survives with the
    /// same batch; owned pending moves with it. At full occupancy the
    /// dequeue guard and the nested budget refuse with typed
    /// capacity-blocked — never empty — while staged transfers still move.
    /// Child cleanup keeps the retained batch owned until its honest
    /// disposal. Work charges are observed exactly through the ceiling.
    #[test]
    fn pressure_credits_survive_pause_and_terminal_handoff() {
        const WORK_CEILING: u64 = 16 * 1024 * 1024;

        // Successful nonempty paused apply, no deadline: three loader
        // records plus one malformed dequeued through the real adapter,
        // applied, retired and dispatched exactly once.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        for (hook, malformed) in [(11u64, false), (0, true), (22, false), (33, false)] {
            if malformed {
                session
                    .dequeues
                    .push_back(Ok(Some(DiscoveryItem::Malformed)));
            } else {
                let mut record = loader_record_for(owner, child.pid());
                record.hook_ts_ns = hook;
                session
                    .dequeues
                    .push_back(Ok(Some(DiscoveryItem::Record(record))));
            }
        }
        let (records, malformed) = with_session_io(&mut engine, &mut session, &child, |io| {
            let mut records = Vec::new();
            while let Some(item) = io.dequeue().expect("room to dequeue") {
                if let DiscoveryItem::Record(record) = item {
                    records.push(record);
                }
            }
            (records, io.malformed)
        });
        assert_eq!(records.len(), 3);
        assert_eq!(malformed, 1, "dequeue counts malformed beside records");
        let mut terminal_batch = None;
        let outcome = with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(records, None, true, true, &mut terminal_batch)
                .expect("a clean paused apply succeeds")
        });
        // The malformed item honestly withholds required-complete: the
        // batch applied and retired, but one unit was never validated.
        assert!(!outcome.required_complete);
        assert_eq!(engine.dispatched_loader_records(), 3);
        assert!(terminal_batch.is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
        assert_eq!(engine.discovery_held_len(), 0);
        assert_eq!(engine.unvalidated_discovery_for_test(), 0);

        // The same apply with a deadline installs it into the budget.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        let mut terminal_batch = None;
        let outcome = with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(
                vec![loader_record_for(owner, child.pid())],
                Some(u64::MAX),
                true,
                true,
                &mut terminal_batch,
            )
            .expect("a deadline apply succeeds")
        });
        // A single loader hit needs revalidation: incomplete is routine
        // pause cycling, not failure — the record still dispatched.
        assert!(!outcome.required_complete);
        assert_eq!(engine.dispatched_loader_records(), 1);
        assert_eq!(engine.installed_budget_deadline_for_test(), Some(u64::MAX));

        // Pure renewals complete: nothing pending, nothing to revalidate.
        let (child, mut engine, _owner, mut session) = pause_credit_harness();
        let mut terminal_batch = None;
        let outcome = with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(
                vec![exec_record_for(5_000_001), exec_record_for(5_000_002)],
                None,
                true,
                true,
                &mut terminal_batch,
            )
            .expect("a renewal apply succeeds")
        });
        assert!(outcome.required_complete);
        assert_eq!(engine.discovery_held_len(), 0);

        // Error prefix round trip: two records plus a ring failure retain
        // with original authority; the restored batch completes and every
        // record dispatches exactly once — no clone, no replay.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        for hook in [11u64, 22] {
            let mut record = loader_record_for(owner, child.pid());
            record.hook_ts_ns = hook;
            session
                .dequeues
                .push_back(Ok(Some(DiscoveryItem::Record(record))));
        }
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("a failed terminal drain is loss, never a batch error")
        });
        let batch = terminal_batch.as_ref().expect("prefix retained");
        assert_eq!((batch.record_count(), batch.complete()), (2, false));
        assert_eq!(batch.authority.owner, owner);
        assert_eq!(batch.authority.exports, [terminal_export()]);
        assert_eq!(batch.tagged_owners(), [Some(owner), Some(owner)]);
        assert_eq!(
            batch.record_hook_stamps_for_test(),
            [11, 22],
            "original timing brackets survive"
        );
        assert_eq!(
            engine.terminal_journal_for_test(),
            Some((owner, false, false))
        );
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(
            engine.discovery_held_len(),
            0,
            "the engine released the prefix to its single coordinator owner"
        );
        let mut record = loader_record_for(owner, child.pid());
        record.hook_ts_ns = 33;
        session
            .dequeues
            .push_back(Ok(Some(DiscoveryItem::Record(record))));
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the restored batch completes")
        });
        assert!(terminal_batch.is_none(), "the batch moved exactly once");
        assert_eq!(
            engine.dispatched_loader_records(),
            3,
            "two retained plus one fresh dispatch exactly once"
        );
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
        assert_eq!(engine.discovery_held_len(), 0);

        // Predispatch retry: the first failure keeps the same batch and
        // owes exactly one retry; owned pending moves with the recovery.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        for hook in [11u64, 22] {
            let mut record = loader_record_for(owner, child.pid());
            record.hook_ts_ns = hook;
            session
                .dequeues
                .push_back(Ok(Some(DiscoveryItem::Record(record))));
        }
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the prefix retains")
        });
        assert!(terminal_batch.is_some());
        session.fail_counter_reads([true]);
        let regain = vec![exec_record_for(5_000_001), exec_record_for(5_000_002)];
        let error = with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(regain, None, true, false, &mut terminal_batch)
                .expect_err("the failed predispatch errors")
        });
        assert!(
            error.message.contains("batch application failed"),
            "unexpected error: {}",
            error.message
        );
        assert_eq!(
            engine.terminal_journal_for_test(),
            Some((owner, false, true)),
            "exactly one retry is owed"
        );
        let batch = terminal_batch.as_ref().expect("same batch returned");
        // The refused ordinary records joined the install: they ride the
        // retry inside the batch, untagged, behind the retained prefix.
        assert_eq!((batch.record_count(), batch.complete()), (4, false));
        assert_eq!(batch.authority.owner, owner);
        assert_eq!(
            batch.tagged_owners(),
            [Some(owner), Some(owner), None, None]
        );
        assert_eq!(
            engine.discovery_held_len(),
            0,
            "install moved every record into the single returned batch"
        );
        let mut record = loader_record_for(owner, child.pid());
        record.hook_ts_ns = 33;
        session
            .dequeues
            .push_back(Ok(Some(DiscoveryItem::Record(record))));
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the retry completes")
        });
        assert!(terminal_batch.is_none());
        assert_eq!(engine.dispatched_loader_records(), 3);
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(
            engine.discovery_held_len(),
            0,
            "pending and batch both settled"
        );
        assert_eq!(engine.unvalidated_discovery_for_test(), 0);

        // Owned pending moves: an ordinary apply refused by predispatch
        // parks its records in pending, and the recovery dispatches them.
        let (child, mut engine, _owner, mut session) = pause_credit_harness();
        session.fail_counter_reads([true]);
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(
                vec![exec_record_for(5_000_001), exec_record_for(5_000_002)],
                None,
                true,
                false,
                &mut terminal_batch,
            )
            .expect_err("the failed predispatch errors")
        });
        assert_eq!(
            engine.discovery_held_len(),
            2,
            "refused records park owned in pending"
        );
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the recovery dispatches pending")
        });
        assert_eq!(engine.discovery_held_len(), 0);
        assert_eq!(engine.unvalidated_discovery_for_test(), 0);

        // Dequeue guard: staged pops are transfers and always proceed, but
        // a ring read at full occupancy is an explicit capacity block.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        session.dequeues.extend((0..3_996).map(|_| {
            Ok(Some(DiscoveryItem::Record(loader_record_for(
                owner,
                child.pid(),
            ))))
        }));
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the prefix retains")
        });
        let batch = terminal_batch.as_ref().expect("prefix retained");
        assert_eq!(batch.record_count(), 3_996);
        // Install the batch into the engine so it counts as held while
        // staging fills the last 100 credits; staged pops then transfer
        // in order.
        engine
            .install_terminal_batch(terminal_batch.take().expect("prefix retained"), Vec::new())
            .expect("the pending journal accepts its batch");
        assert_eq!(engine.discovery_held_len(), 3_996);
        session.dequeues.extend((0..100u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                5_000_000 + index,
            ))))
        }));
        session.dequeues.extend((0..4u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                6_000_000 + index,
            ))))
        }));
        let staged = session
            .stage_discovery(100, engine.discovery_held_len())
            .unwrap();
        assert_eq!((staged.staged, staged.capacity_blocked), (100, false));
        let pids = with_session_io(&mut engine, &mut session, &child, |io| {
            let mut pids = Vec::new();
            for _ in 0..100 {
                match io.dequeue().expect("staged transfers proceed") {
                    Some(DiscoveryItem::Record(record)) => {
                        pids.push((record.pid_tgid >> 32) as u32)
                    }
                    _other => panic!("expected a staged record"),
                }
            }
            pids
        });
        assert_eq!(pids, (5_000_000..5_000_100).collect::<Vec<_>>());
        assert_eq!(session.staged_discovery_len(), 0);
        // The transfers freed room: the next dequeue reads fresh.
        let fresh = with_session_io(&mut engine, &mut session, &child, |io| {
            io.dequeue().expect("freed room reads fresh")
        });
        assert!(matches!(
            fresh,
            Some(DiscoveryItem::Record(record)) if (record.pid_tgid >> 32) as u32 == 6_000_000
        ));

        // Full occupancy blocks the ring read with a typed refusal.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        session.dequeues.extend((0..DISCOVERY_HELD_CAP).map(|_| {
            Ok(Some(DiscoveryItem::Record(loader_record_for(
                owner,
                child.pid(),
            ))))
        }));
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        session.dequeues.extend((0..8u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                6_000_000 + index,
            ))))
        }));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the prefix retains")
        });
        engine
            .install_terminal_batch(terminal_batch.take().expect("prefix retained"), Vec::new())
            .expect("the pending journal accepts its batch");
        assert_eq!(engine.discovery_held_len(), DISCOVERY_HELD_CAP);
        assert_eq!(session.staged_discovery_len(), 0);
        let spare_before = session.dequeues.len();
        // The budget stopped the retain at 4,096 before the scripted
        // error: the error plus eight spare records stay queued.
        assert_eq!(spare_before, 9);
        let blocked = with_session_io(&mut engine, &mut session, &child, |io| {
            io.dequeue().err().expect("full occupancy blocks")
        });
        assert!(
            blocked.contains("shared storage allowance"),
            "unexpected refusal: {blocked}"
        );
        assert_eq!(
            session.dequeues.len(),
            spare_before,
            "a blocked dequeue never reads"
        );

        // Nested budget mechanics: staged pops transfer free, ring reads
        // consume, and the stop carries its exact prefix.
        let (child, _engine, _owner, mut session) = pause_credit_harness();
        session.dequeues.extend((0..5u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                5_000_000 + index,
            ))))
        }));
        session.stage_discovery(5, 0).expect("room to stage");
        session.dequeues.extend((0..4u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                6_000_000 + index,
            ))))
        }));
        let mut stop_seen = false;
        let stopped = collect_timed_retirement(
            &mut session,
            &child,
            None,
            &mut stop_seen,
            false,
            &std::cell::Cell::new(false),
            &std::cell::Cell::new(0),
        )
        .err()
        .expect("zero budget stops");
        let stopped = stopped
            .downcast::<IncompleteTerminalDrain>()
            .expect("typed capacity stop");
        assert!(stopped.capacity_blocked && !stopped.backlog);
        assert_eq!(stopped.records.len(), 5, "staged transfers move free");
        assert_eq!(session.staged_discovery_len(), 0);
        assert_eq!(session.dequeues.len(), 4, "no ring read past the stop");
        let spare = collect_timed_retirement(
            &mut session,
            &child,
            None,
            &mut stop_seen,
            false,
            &std::cell::Cell::new(false),
            &std::cell::Cell::new(3),
        )
        .err()
        .expect("three units of room stop at the fourth");
        // The spare EXEC pids never name the child, so no stop is seen.
        assert!(!stop_seen);
        let spare = spare
            .downcast::<IncompleteTerminalDrain>()
            .expect("typed capacity stop");
        assert!(spare.capacity_blocked && !spare.backlog);
        assert_eq!((spare.records.len(), spare.malformed), (3, 0));
        assert_eq!(session.dequeues.len(), 1);

        // Exact pause charges: records plus malformed once, never replayed.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        assert!(engine.budget_charge_for_test(WORK_CEILING - 4));
        for (hook, malformed) in [(11u64, false), (0, true), (22, false), (33, false)] {
            if malformed {
                session
                    .dequeues
                    .push_back(Ok(Some(DiscoveryItem::Malformed)));
            } else {
                let mut record = loader_record_for(owner, child.pid());
                record.hook_ts_ns = hook;
                session
                    .dequeues
                    .push_back(Ok(Some(DiscoveryItem::Record(record))));
            }
        }
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            let mut records = Vec::new();
            while let Some(item) = io.dequeue().expect("room to dequeue") {
                if let DiscoveryItem::Record(record) = item {
                    records.push(record);
                }
            }
            io.apply_batch(records, None, true, true, &mut terminal_batch)
                .expect("the charged apply succeeds")
        });
        assert!(
            !engine.budget_charge_for_test(1),
            "three records plus one malformed consumed exactly four units"
        );

        // Child cleanup keeps the retained batch owned until honest
        // disposal: exact records out, nothing left behind.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        for hook in [11u64, 22] {
            let mut record = loader_record_for(owner, child.pid());
            record.hook_ts_ns = hook;
            session
                .dequeues
                .push_back(Ok(Some(DiscoveryItem::Record(record))));
        }
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the prefix retains")
        });
        let batch = terminal_batch.as_ref().expect("prefix retained");
        assert_eq!((batch.record_count(), batch.complete()), (2, false));
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.detach_pause_links().expect("child link cleanup runs");
            io.cleanup_terminal_batch_without_replay(&mut terminal_batch)
                .expect("honest disposal succeeds")
        });
        assert!(terminal_batch.is_none(), "the batch moved out exactly once");
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
        assert_eq!(engine.discovery_held_len(), 0);
        assert_eq!(
            engine.dispatched_loader_records(),
            0,
            "disposed, never replayed"
        );
    }
