
    #[test]
    fn round7_adopted_incomplete_batch_collects_to_empty_before_dispatch() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let unrelated = LoaderContextId::from_case_id(9);
        let mut session = ScriptedSession::with_records([], 16);
        let carried = carried_empty_terminal_batch(&mut engine, &mut session, &child);
        let mut terminal_batch = Some(carried);
        session
            .dequeues
            .extend([queued(unrelated, child.pid()), Ok(None)]);

        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(
                vec![loader_record_for(owner, child.pid())],
                None,
                true,
                false,
                &mut terminal_batch,
            )
            .unwrap()
        });

        assert_eq!(engine.dispatched_loader_records(), 2);
        assert!(session.dequeues.is_empty());
        assert!(terminal_batch.is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
    }

    #[test]
    fn round7_active_revalidation_counts_nested_malformed_once_without_raw_record() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, _) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session
            .dequeues
            .extend([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Auto,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator.arm_for_test();

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.revalidate_after_release(io).unwrap()
        });

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(engine.malformed_discovery_for_test(), 1);
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert!(coordinator.pending_records.is_empty());
    }

    #[test]
    fn round7_started_journal_failure_runs_full_cleanup_and_later_flushes_generic_once() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        engine.start_cleanup_only_terminal_journal_for_test(owner);
        let mut session = ScriptedSession::with_records([], 16);
        session
            .dequeues
            .extend([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]);
        session.fail_counter_reads([true]);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Auto,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator.arm_for_test();
        coordinator.epoch.authorization_consumed = true;
        coordinator.may_be_stopped = true;
        coordinator
            .pending_records
            .push(loader_record_for(owner, child.pid()));
        coordinator.unvalidated_records = 2;

        let first = with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap_err()
        });

        assert!(first.lifecycle());
        assert_eq!(
            engine.terminal_journal_for_test(),
            Some((owner, true, true))
        );
        assert_eq!(engine.pending_discovery_records_for_test(), 1);
        assert_eq!(engine.malformed_discovery_for_test(), 1);
        assert_eq!(engine.unvalidated_discovery_for_test(), 2);
        assert_eq!(engine.capture_facts().discovery_truncated, 3);
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert!(!coordinator.cleaned);

        engine.tombstone_loader_context_for_test(owner);
        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap()
        });
        assert_eq!(engine.pending_discovery_records_for_test(), 0);
        assert_eq!(engine.dispatched_loader_records(), 1);
        assert_eq!(engine.malformed_discovery_for_test(), 1);
        assert_eq!(engine.unvalidated_discovery_for_test(), 2);
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert!(coordinator.cleaned);

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap()
        });
        assert_eq!(engine.dispatched_loader_records(), 1);
    }

    #[test]
    fn round7_rejected_cleanup_keeps_the_coordinator_terminal_batch() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        let mut carried = carried_empty_terminal_batch(&mut engine, &mut session, &child);
        carried.extend([loader_record_for(owner, child.pid())]);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator.terminal_batch = Some(carried);
        engine.start_cleanup_only_terminal_journal_for_test(owner);
        let truncated = engine.capture_facts().discovery_truncated;

        let error = with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap_err()
        });

        assert!(error.lifecycle());
        assert!(error.to_string().contains("dispatched terminal authority"));
        let carried = coordinator
            .terminal_batch
            .as_ref()
            .expect("rejected cleanup keeps coordinator ownership");
        assert_eq!(carried.authority.owner, owner);
        assert_eq!(carried.authority.exports, [terminal_export()]);
        assert_eq!(carried.record_count(), 1);
        assert_eq!(carried.tagged_owners(), [Some(owner)]);
        assert!(!carried.complete());
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(engine.capture_facts().discovery_truncated, truncated);
        assert_eq!(
            engine.terminal_journal_for_test(),
            Some((owner, true, true))
        );
    }

    #[test]
    fn real_adapter_nested_generation_loss_counts_without_retaining_raw_bytes() {
        let mut child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("start drain")));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .unwrap()
        });
        assert_eq!(terminal_batch.as_ref().unwrap().record_count(), 0);

        child.release().unwrap();
        assert!(
            child
                .pin()
                .wait_ready(Some(Duration::from_secs(5)))
                .unwrap(),
            "the owned child must reach its ordinary end"
        );
        child.wait_for(Some(Duration::ZERO), false).unwrap();
        session.dequeues.push_back(queued(owner, child.pid()));
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .unwrap()
        });

        assert_eq!(engine.capture_facts().discovery_truncated, 1);
        assert!(terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    /// The coordinator/adapter round trip: a real counter failure hands the
    /// exact owner, export snapshot and tagged records back to the coordinator,
    /// and the one retry installs and dispatches that batch exactly once.
    #[test]
    fn the_coordinator_round_trips_the_exact_terminal_owner_and_exports() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let unrelated = LoaderContextId::from_case_id(9);
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        session.dequeues.extend([
            queued(unrelated, child.pid()),
            Err(anyhow::anyhow!("scripted ring read failed")),
        ]);
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("a failed terminal drain is loss, never a batch error")
        });
        let carried = terminal_batch
            .take()
            .expect("a deferral hands the exact batch to the coordinator");
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );

        session.fail_counter_reads([true]);
        let error = with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator
                .service_deferred(
                    io,
                    TimedItem {
                        before_ns: 1,
                        after_ns: 2,
                        item: DiscoveryItem::Record(loader_record_for(owner, child.pid())),
                        terminal_batch: Some(carried),
                    },
                )
                .unwrap_err()
        });

        assert!(
            error
                .to_string()
                .contains("discovery batch application failed"),
            "{error}"
        );
        let retained = coordinator
            .terminal_batch
            .as_ref()
            .expect("the coordinator keeps the exact batch for its one retry");
        assert_eq!(retained.authority.owner, owner);
        assert_eq!(retained.authority.exports, [terminal_export()]);
        assert_eq!(
            retained.tagged_owners(),
            [None, Some(owner)],
            "only the owned record carries terminal authority"
        );
        assert!(
            !retained.complete(),
            "appending the coordinator record cannot prove the collector empty"
        );
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(
            engine.loader_context_state_for_test(owner),
            Some("tombstoned")
        );

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator
                .service_deferred(
                    io,
                    TimedItem {
                        before_ns: 3,
                        after_ns: 4,
                        item: DiscoveryItem::Record(loader_record_for(unrelated, child.pid())),
                        terminal_batch: None,
                    },
                )
                .expect("the retry applies the restored batch")
        });

        assert!(coordinator.terminal_batch.is_none());
        assert_eq!(
            engine.dispatched_loader_records(),
            3,
            "install, take and restore dispatch the whole batch exactly once"
        );
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    fn carried_empty_terminal_batch(
        engine: &mut Engine,
        session: &mut ScriptedSession,
        child: &OwnedChild,
    ) -> TerminalBatch {
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("start drain")));
        let mut terminal_batch = None;
        with_session_io(engine, session, child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .unwrap()
        });
        terminal_batch.take().unwrap()
    }

    #[test]
    fn real_terminal_cleanup_retries_the_same_batch_once_and_dispatches_once() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        let carried = carried_empty_terminal_batch(&mut engine, &mut session, &child);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator.terminal_batch = Some(carried);
        coordinator
            .pending_records
            .push(loader_record_for(owner, child.pid()));
        session.fail_counter_reads([true]);
        let reads = session.counter_reads();

        let error = with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap_err()
        });

        assert!(error.to_string().contains("application failed"), "{error}");
        assert_eq!(
            session.counter_reads() - reads,
            3,
            "one failed application plus the retry's generic and terminal gates"
        );
        assert_eq!(engine.dispatched_loader_records(), 1);
        assert!(coordinator.terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    #[test]
    fn real_terminal_cleanup_two_failures_clear_without_a_third_or_dispatch() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        let carried = carried_empty_terminal_batch(&mut engine, &mut session, &child);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator.terminal_batch = Some(carried);
        coordinator
            .pending_records
            .push(loader_record_for(owner, child.pid()));
        session.fail_counter_reads([true, true, false]);
        let reads = session.counter_reads();

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap_err()
        });

        assert_eq!(session.counter_reads() - reads, 2, "no third application");
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert!(coordinator.terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    #[test]
    fn round6_initial_ordinary_cleanup_continues_new_terminal_authority_once() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session
            .dequeues
            .extend([Ok(None), Err(anyhow::anyhow!("initial terminal drain"))]);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );
        coordinator
            .pending_records
            .push(loader_record_for(owner, child.pid()));
        let reads = session.counter_reads();

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap()
        });

        assert_eq!(session.counter_reads() - reads, 3);
        assert!(coordinator.terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    #[test]
    fn round6_never_cleanup_does_not_turn_an_ordinary_zero_into_pause_debt() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());
        let mut io = FakeIo {
            now: VecDeque::from([Ok(0), Ok(1), Ok(2), Ok(3)]),
            queue: VecDeque::from([
                Ok(Some(DiscoveryItem::Record(record(1, 0, false)))),
                Ok(None),
            ]),
            ..FakeIo::default()
        };

        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(io.apply_pause_owned, [false]);
        assert!(!coordinator.may_be_stopped);
        assert!(!coordinator.epoch.zero_candidate);
        assert!(!io.events.contains(&"resume"));
    }

    /// The final cleanup finds the key gone: under `auto` a counted gap, not
    /// a failed capture.
    #[test]
    fn a_final_cleanup_without_the_key_releases_the_child() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.arm_for_test();
            let mut io = FakeIo::default();

            let result = coordinator.cleanup(&mut io);

            assert_eq!(result.is_ok(), policy == PausePolicy::Auto, "{policy:?}");
            assert_eq!(resumes(&io), 1, "{policy:?}");
            assert_eq!(io.stop_doubts.len(), 1, "{policy:?}");
            assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{policy:?}");
        }
    }

    #[test]
    fn round6_nested_malformed_is_counted_once_without_a_raw_record() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, _) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        let mut terminal_batch = None;
        session
            .dequeues
            .extend([Ok(Some(DiscoveryItem::Malformed)), Ok(None)]);

        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .unwrap()
        });

        assert_eq!(engine.malformed_discovery_for_test(), 1);
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert!(terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
    }

    /// The real `revalidate_after_release` collector runs deadline-less and
    /// unowned: it retains its records instead of raising a pause deferral no
    /// pause owner could classify.
    #[test]
    fn ordinary_revalidation_through_the_real_adapter_never_defers() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let (mut engine, owner) = Engine::retiring_loader_context(child.pid());
        let mut session = ScriptedSession::with_records([], 16);
        session.detach_exports = vec![terminal_export()];
        session.dequeues.extend([
            queued(owner, child.pid()),
            Err(anyhow::anyhow!("scripted ring read failed")),
            Err(anyhow::anyhow!("scripted ring read failed again")),
        ]);
        let mut coordinator = PauseCoordinator::for_test(
            PausePolicy::Never,
            child.pid(),
            child.generation().get(),
            stopped(),
        );

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator
                .revalidate_after_release(io)
                .expect("an ordinary revalidation never returns a pause deferral")
        });

        let batch = engine
            .terminal_batch_for_test()
            .expect("the ordinary collector kept its record");
        assert_eq!(batch.record_count(), 1);
        assert_eq!(batch.tagged_owners(), [Some(owner)]);
        assert!(!batch.complete());
        assert_eq!(engine.dispatched_loader_records(), 0);
        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert!(!coordinator.is_armed());

        with_session_io(&mut engine, &mut session, &child, |io| {
            coordinator.cleanup(io).unwrap()
        });
        assert_eq!(engine.dispatched_loader_records(), 1);
        assert!(coordinator.terminal_batch.is_none());
        assert!(engine.terminal_batch_for_test().is_none());
        assert_eq!(engine.terminal_journal_for_test(), None);
        assert_eq!(engine.loader_context_state_for_test(owner), None);
    }

    #[test]
    fn ordinary_revalidation_rejects_a_pause_owned_deferral() {
        let mut io = FakeIo {
            revalidation_deferred: Some(TimedItem {
                before_ns: 1,
                after_ns: 2,
                item: DiscoveryItem::Record(record(10, 0, false)),
                terminal_batch: None,
            }),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());

        let error = coordinator.revalidate_after_release(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(error.to_string().contains("ordinary revalidation"));
        assert_eq!(io.revalidation_pause_owned, [false]);
        assert_eq!(io.events, ["revalidate"]);
    }

    #[test]
    fn disabled_auto_revalidation_keeps_the_single_arm_failure_attempt() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        io.same_generation = true;
        io.revalidation_item = Some(DiscoveryItem::Record(record(10, 0, false)));

        coordinator.revalidate_after_release(&mut io).unwrap();

        assert_eq!(io.revalidation_pause_owned, [false]);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(coordinator.counters().valid());
        assert!(!io.events.contains(&"resume"));
    }

    #[test]
    fn disabled_auto_revalidation_error_is_lifecycle_without_pause_side_effects() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        let counters = coordinator.counters();
        io.same_generation = true;
        io.revalidation_error = Some("dynamic loader attachment invariant failed".into());

        let error = coordinator.revalidate_after_release(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert!(!error.required());
        assert_eq!(coordinator.counters(), counters);
        assert!(coordinator.counters().valid());
        assert_eq!(io.revalidation_pause_owned, [false]);
        assert_eq!(io.events, ["revalidate"]);
        assert_eq!(io.authorization, None);
    }

    #[test]
    fn ordinary_retirement_zero_never_creates_pause_debt() {
        let mut clocks = VecDeque::from([Ok(1), Ok(2), Ok(3), Ok(4)]);
        let mut items = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(record(10, 0, false)))),
            Ok(None),
        ]);
        let mut stop_candidate_seen = false;

        let (records, malformed) = collect_timed_retirement_with(
            41,
            None,
            &mut stop_candidate_seen,
            false,
            None,
            || clocks.pop_front().expect("two clocks per dequeue"),
            || items.pop_front().expect("one item then empty"),
            || Ok(true),
        )
        .unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(malformed, 0);
        assert!(!stop_candidate_seen);
    }

    #[test]
    fn terminal_collection_reports_the_dequeued_prefix_on_post_dequeue_failure() {
        let mut clocks = VecDeque::from([Ok(1), Err(anyhow::anyhow!("post-clock"))]);
        let mut items = VecDeque::from([Ok(Some(DiscoveryItem::Record(record(10, 0, false))))]);
        let mut stop_candidate_seen = false;

        let error = match collect_timed_retirement_with(
            41,
            Some(100),
            &mut stop_candidate_seen,
            true,
            None,
            || clocks.pop_front().expect("clock for queued record"),
            || items.pop_front().expect("queued record"),
            || Ok(true),
        ) {
            Err(error) => error,
            Ok(_) => panic!("post-dequeue clock failure must retain the collected prefix"),
        };

        assert!(
            error
                .to_string()
                .contains("1 terminal record retained for retry"),
            "{error:#}"
        );
        let retained = error.downcast::<IncompleteTerminalDrain>().unwrap();
        assert_eq!(retained.records.len(), 1);
        assert_eq!(retained.records[0].hook_ts_ns, 10);
        assert_eq!(retained.malformed, 0);
    }

    #[test]
    fn nested_deadline_is_marked_at_its_source_not_from_rendered_text() {
        for clocks in [VecDeque::from([Ok(101)]), VecDeque::from([Ok(1), Ok(101)])] {
            let mut clocks = clocks;
            let mut item = Some(DiscoveryItem::Record(record(1, 0, false)));
            let mut stop_candidate_seen = false;
            let nested_deadline = std::cell::Cell::new(false);
            let result = collect_timed_retirement_with(
                41,
                Some(100),
                &mut stop_candidate_seen,
                true,
                Some(&nested_deadline),
                || clocks.pop_front().expect("bounded deadline clocks"),
                || Ok(item.take()),
                || Ok(true),
            );
            assert!(result.is_err());
            assert!(nested_deadline.get());
        }
    }

    /// Every post-dequeue terminal failure owns the item it already removed
    /// from the ring: generation loss, record-timing validation, and the
    /// duplicate/unaccounted check must all report it in the retained prefix.
    #[test]
    fn every_post_dequeue_terminal_failure_retains_the_current_item() {
        let retained_by =
            |deadline: Option<u64>, item: DiscoveryItem, record_ns: u64, same_generation: bool| {
                let mut clocks = VecDeque::from([Ok(1), Ok(2)]);
                let mut items = VecDeque::from([Ok(Some(item))]);
                let mut stop_candidate_seen = false;
                let error = match collect_timed_retirement_with(
                    41,
                    deadline,
                    &mut stop_candidate_seen,
                    true,
                    None,
                    || clocks.pop_front().expect("clock for queued record"),
                    || items.pop_front().expect("queued record"),
                    || Ok(same_generation),
                ) {
                    Err(error) => error,
                    Ok(_) => panic!("a post-dequeue terminal failure must retain the prefix"),
                };
                let _ = record_ns;
                error
                    .downcast::<IncompleteTerminalDrain>()
                    .expect("the terminal route reports an incomplete drain")
            };

        let generation = retained_by(None, DiscoveryItem::Record(record(1, 0, false)), 1, false);
        assert!(generation.records.is_empty());
        assert_eq!(generation.malformed, 0);
        assert_eq!(generation.unvalidated_records, 1);

        let malformed_generation = retained_by(None, DiscoveryItem::Malformed, 0, false);
        assert!(malformed_generation.records.is_empty());
        assert_eq!(malformed_generation.malformed, 1);
        assert_eq!(malformed_generation.unvalidated_records, 0);

        let timing = retained_by(
            Some(100),
            DiscoveryItem::Record(record(50, COALESCED_NO_HELPER_RC, true)),
            50,
            true,
        );
        assert_eq!(timing.records.len(), 1);
        assert_eq!(timing.records[0].hook_ts_ns, 50);
        assert_eq!(timing.unvalidated_records, 0);

        let unaccounted = retained_by(
            Some(100),
            DiscoveryItem::Record(record(1, 0, false)),
            1,
            true,
        );
        assert_eq!(unaccounted.records.len(), 1);
        assert_eq!(unaccounted.records[0].hook_ts_ns, 1);
        assert_eq!(unaccounted.unvalidated_records, 0);
        assert!(
            unaccounted.to_string().contains("duplicate or unaccounted"),
            "{unaccounted:#}"
        );
    }

    #[test]
    fn nested_generation_loss_precedes_a_coincident_deadline() {
        let mut clocks = VecDeque::from([Ok(1), Ok(101)]);
        let mut item = Some(DiscoveryItem::Record(record(1, 0, false)));
        let mut stop_candidate_seen = false;

        let error = match collect_timed_retirement_with(
            41,
            Some(100),
            &mut stop_candidate_seen,
            true,
            None,
            || clocks.pop_front().expect("before and after clocks"),
            || Ok(item.take()),
            || Ok(false),
        ) {
            Err(error) => error.downcast::<IncompleteTerminalDrain>().unwrap(),
            Ok(_) => panic!("generation loss must fail the nested drain"),
        };

        assert!(error.to_string().contains("generation changed"));
        assert!(error.records.is_empty());
        assert_eq!(error.unvalidated_records, 1);
    }

    #[test]
    fn required_prearm_generation_failure_uses_the_terminal_route() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());

        let error = coordinator.arm(&mut io).unwrap_err();

        assert!(error.required());
        assert!(
            error
                .to_string()
                .contains("[pause_diag=arm_failed_before_epoch]")
        );
        assert_eq!(
            io.events,
            ["dequeue", "account", "read", "remove", "detach"]
        );
        assert!(!io.events.contains(&"resume"));
    }

    #[test]
    fn auto_arm_failure_is_one_disabled_partial_with_its_pre_epoch_token() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled());
        assert!(!coordinator.is_armed());
        assert_eq!(coordinator.pending_diagnostic, None);
    }

    #[test]
    fn auto_arm_failure_with_stale_armed_key_removes_resumes_and_gaps() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_ARMED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // Removal before resume: nothing can stop after the acknowledged
        // delete, and the resume releases any stop that landed before it.
        assert_eq!(io.events, ["read", "remove", "resume"]);
        assert_eq!(io.authorization, None);
        assert!(io.resumed);
        assert!(!coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.unconfirmed_notes, 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        // A proven disarm owes no backlog: the next pass is silent.
        io.events.clear();
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
    }

    #[test]
    fn auto_arm_failure_with_landed_stop_releases_it_at_once() {
        let mut io = FakeIo {
            same_generation: false,
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        assert_eq!(io.events, ["read", "remove", "resume"]);
        assert_eq!(io.authorization, None);
        assert!(io.resumed);
        assert!(!coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.unconfirmed_notes, 1);
    }

    #[test]
    fn auto_arm_failure_before_first_issuance_owes_no_disarm_io() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // The session map holds no key before the first issuance, so a
        // failed first arm files only the named gap: no read, no
        // removal, no signal.
        assert!(io.events.is_empty());
        assert!(!io.resumed);
        assert!(!coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.unconfirmed_notes, 1);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    #[test]
    fn always_arm_failure_files_the_named_gap_through_its_terminal_route() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm(&mut io).unwrap_err();
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.unconfirmed_notes, 1);
    }

    #[test]
    fn successful_arm_records_key_issuance_for_later_disarm_doubt() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert!(!coordinator.key_issued);
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        assert!(coordinator.key_issued);
    }

    #[test]
    fn auto_rearm_failure_with_clean_kernel_reads_but_owes_no_resume() {
        let mut io = FakeIo {
            same_generation: false,
            ..FakeIo::default()
        };
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.key_issued = true;

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);

        // After an issuance doubt reads, but an absent key owes no
        // removal and no signal: only the read and the named gap.
        assert_eq!(io.events, ["read"]);
        assert!(!io.resumed);
        assert!(!coordinator.disarm_owed);
        assert_eq!(io.arm_failed_notes, 1);
        assert_eq!(io.unconfirmed_notes, 1);
    }
