    /// Drives the real `arm` (not `arm_for_test`) so the hold snapshots
    /// the arm clock, then points the scripted authorization at the won
    /// REQUESTED the service cycle consumes. `arm_now` is consumed first.
    fn armed_hold_coordinator(io: &mut FakeIo, arm_now: Result<u64, String>) -> PauseCoordinator {
        io.now.push_front(arm_now);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut *io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);
        coordinator
    }

    /// The first completed pause cycle freezes the from-start hold: the
    /// arm lower bound plus the last stopped sample before the resume. A
    /// re-arm and a second completed cycle neither move the frozen end nor
    /// replace the first arm's start.
    #[test]
    fn pause_hold_freezes_first_hold_at_resume() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(None);
        let mut coordinator = armed_hold_coordinator(&mut io, Ok(5));
        coordinator.successors_left = 0;

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        let frozen = PauseGateHold {
            start_ns: Some(5),
            end_ns: Some(2_000_016),
            continuous: true,
        };
        assert_eq!(coordinator.pause_hold(), Some(frozen));

        // Re-arm after the freeze: the live arm moves, the snapshot stays.
        io.now.push_front(Ok(20));
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);
        io.resume_authorization = Some(Some(PAUSE_REQUESTED));
        io.queue = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(record(25, 0, false)))),
            Ok(None),
            Ok(None),
        ]);
        io.now.push_back(Ok(26));
        io.now.push_back(Ok(27));
        io.states = VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(stopped())]);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(2));
        assert_eq!(coordinator.pause_hold(), Some(frozen));
    }

    /// A cycle that fails after stopping voids the from-start claim and
    /// publishes no end: without a completing resume nothing freezes.
    #[test]
    fn pause_hold_failed_cycle_voids() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_apply = true;
        let mut coordinator = armed_hold_coordinator(&mut io, Ok(5));

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: None,
                continuous: false,
            })
        );
    }

    /// A passive capture never arms: no hold exists at all.
    #[test]
    fn pause_hold_never_policy_yields_none() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());

        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert_eq!(coordinator.pause_hold(), None);
        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.pause_hold(), None);
    }

    /// An arm whose clock read failed proves no start bound: even a fully
    /// confirmed cycle afterward yields no hold, and a later re-arm cannot
    /// smuggle in its own clock as the first bound.
    #[test]
    fn pause_hold_missing_arm_clock_yields_none() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(None);
        let mut coordinator = armed_hold_coordinator(&mut io, Err("clock".into()));
        coordinator.successors_left = 0;

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(coordinator.pause_hold(), None);

        io.now.push_front(Ok(20));
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        assert_eq!(coordinator.pause_hold(), None);
    }

    /// A rejected stop never held the child: the hold voids with no end.
    #[test]
    fn pause_hold_rejected_stop_voids() {
        let mut io = successful_io(vec![record(10, -libc::EPERM as i64, false)]);
        let mut coordinator = armed_hold_coordinator(&mut io, Ok(5));

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: None,
                continuous: false,
            })
        );
    }

    /// A refuted stop candidate (ARMED still held: no hook won) means the
    /// child ran unstopped: the hold voids even though service succeeds.
    #[test]
    fn pause_hold_refuted_candidate_voids() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now.push_front(Ok(5));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        // The arm exchange left ARMED behind: no hook won it.

        coordinator.service(&mut io).unwrap();

        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: None,
                continuous: false,
            })
        );
    }

    /// A refuted first epoch voids sticky: even a fully confirmed later
    /// cycle freezes a gapped hold, never a clean one.
    #[test]
    fn pause_hold_refute_then_complete_freezes_gapped() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now.push_front(Ok(5));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator.successors_left = 0;

        coordinator.service(&mut io).unwrap();
        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: None,
                continuous: false,
            })
        );

        io.authorization = Some(PAUSE_REQUESTED);
        io.queue = VecDeque::from([
            Ok(Some(DiscoveryItem::Record(record(25, 0, false)))),
            Ok(None),
            Ok(None),
        ]);
        io.now.push_back(Ok(26));
        io.now.push_back(Ok(27));
        io.states = VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(stopped())]);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: Some(2_000_032),
                continuous: false,
            })
        );
    }

    /// A second terminal batch colliding with the coordinator's is a
    /// lifecycle failure before any stop: the hold voids.
    #[test]
    fn pause_hold_terminal_batch_collision_voids() {
        let owner = crate::discovery::loader::LoaderContextId::from_case_id(1);
        let mut held = TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        });
        held.extend([record(10, -libc::EPERM as i64, false)]);
        let mut carried = TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: Vec::new(),
        });
        carried.extend([record(10, -libc::EPERM as i64, false)]);
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.hold_start_ns = Some(5);
        coordinator.terminal_batch = Some(held);

        let error = coordinator
            .service_deferred(
                &mut io,
                TimedItem {
                    before_ns: 1,
                    after_ns: 2,
                    item: DiscoveryItem::Record(record(10, -libc::EPERM as i64, false)),
                    terminal_batch: Some(carried),
                },
            )
            .unwrap_err();

        assert!(
            error.to_string().contains("more than one terminal"),
            "{error}"
        );
        // The void latches even though the collision precedes any stop.
        assert_eq!(
            coordinator.pause_hold(),
            Some(PauseGateHold {
                start_ns: Some(5),
                end_ns: None,
                continuous: false,
            })
        );
    }

    #[test]
    fn generation_mismatch_after_resume_is_partial() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(None);
        io.same_generation_results = VecDeque::from([Ok(true), Ok(false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.successors_left = 0;
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 1,
                confirmed: 0,
                partial: 1,
                unavailable: 0,
            }
        );
    }

    #[test]
    fn resume_observation_witnesses_are_bounded_by_the_existing_deadline() {
        for (name, cycles, authorization, exited, now, all_stopped, confirms) in [
            (
                "requested-after-deadline",
                0,
                Some(Some(PAUSE_REQUESTED)),
                false,
                CYCLE_NS + 11,
                false,
                false,
            ),
            (
                "exit-after-deadline",
                1,
                Some(None),
                true,
                CYCLE_NS + 11,
                true,
                false,
            ),
            (
                "running-at-deadline",
                1,
                Some(None),
                false,
                CYCLE_NS + 10,
                false,
                true,
            ),
        ] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.resume_authorization = authorization;
            io.original_exited = exited;
            io.post_resume_all_stopped = all_stopped;
            io.post_resume_now = VecDeque::from([Ok(now)]);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.successors_left = if cycles == 0 {
                MAX_SUCCESSORS_PER_ARM
            } else {
                0
            };
            coordinator.arm_for_test();

            let result = coordinator.service(&mut io);

            assert!(result.is_ok(), "{name}: {result:?}");
            assert_eq!(
                coordinator.counters().confirmed,
                u64::from(confirms),
                "{name}"
            );
            assert_eq!(
                coordinator.counters().partial,
                u64::from(!confirms),
                "{name}"
            );
        }
    }

    #[test]
    fn changed_task_set_after_resume_is_a_valid_execution_witness() {
        for tasks in [
            [(41, b'R'), (42, b'T'), (43, b'R')].into_iter().collect(),
            [(41, b'R')].into_iter().collect(),
        ] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.resume_authorization = Some(None);
            io.states = VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(stopped()), Ok(tasks)]);
            io.post_resume_now = VecDeque::from([Ok(CYCLE_NS + 9)]);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.successors_left = 0;
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        }
    }

    #[test]
    fn all_stopped_at_the_resume_deadline_is_partial_without_waiting_past_it() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.post_resume_all_stopped = true;
        io.resume_authorization = Some(None);
        io.post_resume_now = VecDeque::from([Ok(CYCLE_NS + 10)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.successors_left = 0;
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert_eq!(
            io.events.iter().filter(|event| **event == "wait").count(),
            2
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2,
            "the child is woken once more"
        );
    }

    /// A leader-exit record is produced *after* the arm and still carries the
    /// zero helper result an accepted stop has — its producer is not pause
    /// eligible, so it never enters the exchange at all. The arm clock cannot
    /// tell it from a winner; the map can. An exact ARMED readback proves the
    /// kernel never consumed this arm, so the child was never stopped.
    #[test]
    fn an_unauthorized_zero_record_does_not_cost_an_intact_arm_its_authority() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = successful_io(vec![record(6, 0, false)]);
            io.authorization = None;
            io.now = VecDeque::from([Ok(5)]);
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);

            coordinator
                .service(&mut io)
                .expect("an intact arm is not a lost stop authorization");

            assert_eq!(
                coordinator.counters(),
                PauseCounters::default(),
                "{policy:?}: an unauthorized zero record is not a stop attempt"
            );
            assert!(coordinator.is_armed(), "{policy:?}: the arm survives");
            assert!(coordinator.rearming_enabled, "{policy:?}");
            assert_eq!(
                io.applied.len(),
                1,
                "{policy:?}: the record is still applied"
            );
            assert!(!io.events.contains(&"resume"), "{policy:?}");
            assert_eq!(io.authorization, Some(PAUSE_ARMED), "{policy:?}");
        }
    }

    /// The ring still holds records from before the arm — every hook that
    /// fired between epochs produced one, with the same zero helper result an
    /// accepted stop has. None of them won this arm: the producer reads its
    /// causal timestamp *after* the exchange that would have stopped the child.
    /// Consuming the oldest as the epoch's winner must not discard the real
    /// winner still queued behind it.
    #[test]
    fn a_record_older_than_the_arm_is_never_its_epoch_winner() {
        let mut io = successful_io(vec![record(1, 0, false), record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator.successors_left = 0;
        // The record behind it is the one that won, so the map already reads
        // REQUESTED when the leftover is dequeued.
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert!(!coordinator.is_armed());
        assert!(coordinator.rearming_enabled);
        assert_eq!(
            io.applied.len(),
            2,
            "the stale and winner records are each applied once"
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert_eq!(io.authorization, None);
        coordinator.cleanup(&mut io).unwrap();

        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1,
            "the requested map entry is still stop debt, so cleanup resumes the stopped child"
        );
    }

    /// The other half of the same rule: a record this arm *could* have produced
    /// is still confirmed exactly as before.
    #[test]
    fn a_record_the_arm_could_have_produced_still_confirms_the_stop() {
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        io.authorization = Some(PAUSE_REQUESTED);

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// Servicing a record this coordinator never owned opens no attempt, so it
    /// must not leave a fixed-cycle failure bound behind either: a cleanup drain one
    /// capture later is bounded from its own clock, not from that record.
    #[test]
    fn an_unowned_record_does_not_bound_a_later_cleanup_drain() {
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        coordinator.service(&mut io).unwrap();

        io.fallback_now = 2 * CYCLE_NS;
        coordinator
            .cleanup(&mut io)
            .expect("cleanup is bounded from its own clock");
    }

    /// The loud half: without an intact arm to explain it, a zero candidate is
    /// still an unresolved stop — one attempt, one protective resume, retired.
    #[test]
    fn a_zero_candidate_no_arm_explains_is_still_a_lost_stop_authorization() {
        let mut io = successful_io(vec![record(6, 0, false)]);
        io.authorization = None;
        io.now = VecDeque::from([Ok(5)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        // The authorization this arm installed is gone, and nothing consumed
        // it: unexplained, so the candidate stands.
        io.authorization = None;

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn confirmation_freezes_task_ids_not_their_pre_stop_states() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let pre_stop = [(41, b'S'), (42, b'R')].into_iter().collect();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, pre_stop);
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    /// The kernel clock tick in nanoseconds, read independently of the
    /// coordinator: birth-dating tests script arm and birth instants against
    /// this oracle, not against the code under test.
    fn test_tick_ns() -> u64 {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = if hz > 0 { hz as u64 } else { 100 };
        1_000_000_000 / hz
    }

    /// A birth-dating stop: every stopped sample shows `states` dated by
    /// `starts`, and the last provider hook attach completed at `attach`
    /// (`None`: none recorded, or one in flight). The confirm path takes four
    /// stopped samples (two pre-apply, one post-apply, one post-successor-arm).
    fn birth_dating_io(
        states: BTreeMap<u32, u8>,
        starts: BTreeMap<u32, u64>,
        attach: Option<u64>,
    ) -> FakeIo {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fallback_attach = attach;
        io.states = VecDeque::from([
            Ok(states.clone()),
            Ok(states.clone()),
            Ok(states.clone()),
            Ok(states),
        ]);
        io.starts = VecDeque::from([
            Ok(starts.clone()),
            Ok(starts.clone()),
            Ok(starts.clone()),
            Ok(starts),
        ]);
        io
    }

    /// An armed stop with the preflight threads 41 and 42 born at tick 50.
    /// The coordinator keeps no arm instant in the boot clock, so no arm (a
    /// fresh frame or a successor re-arm) is an input to birth dating; only
    /// `birth_first_seen_after_a_successor_rearm_keeps_partial` runs a real
    /// successor re-arm.
    fn birth_dating_coordinator() -> PauseCoordinator {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.expected_starts = [(41, 50), (42, 50)].into_iter().collect();
        coordinator
    }

    /// Thread 43 joins the preflight threads, born at `birth_tick`.
    fn grown_by_one(birth_tick: u64) -> (BTreeMap<u32, u8>, BTreeMap<u32, u64>) {
        (
            [(41, b'T'), (42, b'T'), (43, b'T')].into_iter().collect(),
            [(41, 50), (42, 50), (43, birth_tick)].into_iter().collect(),
        )
    }

    /// Runs one stop that sees thread 43 born at `birth_tick` against a last
    /// completed attach at `attach_tick`.
    fn birth_dating_stop(birth_tick: u64, attach_tick: Option<u64>) -> PauseCoordinator {
        let tick = test_tick_ns();
        let (grown, starts) = grown_by_one(birth_tick);
        let mut io = birth_dating_io(
            grown,
            starts,
            attach_tick.map(|attach| attach.saturating_mul(tick)),
        );
        let mut coordinator = birth_dating_coordinator();
        coordinator.service(&mut io).unwrap();
        coordinator
    }

    fn assert_covered(coordinator: &PauseCoordinator) {
        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(
            coordinator.expected_tasks.keys().collect::<Vec<_>>(),
            [&41, &42, &43]
        );
        assert!(coordinator.expected_starts.contains_key(&43));
    }

    fn assert_partial(coordinator: &PauseCoordinator) {
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled);
    }

    /// A thread whose floored birth is after the last hook attach is no more
    /// exposed than a preflight thread: the stop adopts it into the expected
    /// set and confirms instead of reporting partial.
    #[test]
    fn thread_born_after_last_attach_is_adopted_and_the_stop_confirms() {
        let tick = test_tick_ns();
        let instant = 100u64.saturating_mul(tick);
        let grown: BTreeMap<u32, u8> = [(41, b'T'), (42, b'T'), (43, b'T')].into_iter().collect();
        let starts: BTreeMap<u32, u64> = [(41, 50), (42, 50), (43, 102)].into_iter().collect();
        let mut io = birth_dating_io(grown, starts, Some(instant));
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(
            coordinator.expected_tasks.keys().collect::<Vec<_>>(),
            [&41, &42, &43]
        );
    }

    /// The OpenSC shape: worker threads born ten ticks or more after the
    /// provider's hooks attached are covered and the stop confirms. Births
    /// date against the attach alone; no arm is an input.
    #[test]
    fn birth_well_after_the_last_attach_is_covered() {
        for birth_tick in [100, 101] {
            let coordinator = birth_dating_stop(birth_tick, Some(90));
            assert_covered(&coordinator);
        }
    }

    /// A thread born before the last hook attach completed might have run
    /// provider code before that provider's hooks were live: the stop keeps
    /// today's partial.
    #[test]
    fn thread_born_before_last_attach_keeps_partial() {
        assert_partial(&birth_dating_stop(99, Some(100)));
    }

    /// A thread born after one provider attached (tick 90) but before a later
    /// module's attach completed (tick 110) dates against the later attach and
    /// keeps today's partial.
    #[test]
    fn later_module_attach_after_the_birth_keeps_partial() {
        assert_partial(&birth_dating_stop(102, Some(110)));
    }

    /// Runs one stop that sees thread 43 born at `birth_tick` against a last
    /// completed attach at `attach_ns`.
    fn birth_dating_stop_at(birth_tick: u64, attach_ns: u64) -> PauseCoordinator {
        let (grown, starts) = grown_by_one(birth_tick);
        let mut io = birth_dating_io(grown, starts, Some(attach_ns));
        let mut coordinator = birth_dating_coordinator();
        coordinator.service(&mut io).unwrap();
        coordinator
    }

    /// The kernel floors the birth to whole ticks, and the floor is a lower
    /// bound on the birth (ruling PT-3): a floor at or before the attach
    /// instant (equality included) keeps today's partial, and any floor
    /// strictly after it is covered, even inside the attach's own tick.
    #[test]
    fn birth_floor_at_or_before_the_attach_keeps_partial_and_a_later_floor_is_covered() {
        let tick = test_tick_ns();
        for (birth_tick, attach_ns) in [
            (99, 100 * tick),
            (100, 100 * tick),
            (100, 100 * tick + 1),
            (101, 101 * tick),
        ] {
            let coordinator = birth_dating_stop_at(birth_tick, attach_ns);
            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "floor {birth_tick} vs attach {attach_ns} must stay partial"
            );
            assert!(!coordinator.rearming_enabled);
        }
        for (birth_tick, attach_ns) in [
            (101, 100 * tick),
            (101, 101 * tick - 1),
            (101, 100 * tick + tick / 4),
        ] {
            assert_covered(&birth_dating_stop_at(birth_tick, attach_ns));
        }
    }

    /// An attach still in flight reports no completed instant: nothing born
    /// after preflight dates as covered.
    #[test]
    fn attach_in_flight_keeps_partial() {
        let clock = HookAttachClock::new();
        let tick = test_tick_ns();
        let earlier = clock.open();
        drop(earlier);
        let completed = clock.completed().expect("a closed attach is recorded");
        let open = clock.open();
        let in_flight = clock.completed();
        assert_eq!(in_flight, None, "an open attach reports no instant");

        let (grown, starts) = grown_by_one(completed / tick + 1_000);
        let mut io = birth_dating_io(grown, starts, in_flight);
        let mut coordinator = birth_dating_coordinator();
        coordinator.service(&mut io).unwrap();
        drop(open);

        assert_partial(&coordinator);
    }

    /// With no attach completion recorded, nothing born after preflight dates
    /// as covered.
    #[test]
    fn no_attach_instant_recorded_keeps_partial() {
        assert_eq!(HookAttachClock::new().completed(), None);
        assert_partial(&birth_dating_stop(102, None));
    }

    /// A thread adopted before this stop's own attach was verified stopped
    /// through that attach (the post-apply and post-arm samples require it
    /// stopped), so the attach completing after its birth does not undo the
    /// adoption.
    #[test]
    fn adopted_thread_survives_the_stops_own_attach() {
        let tick = test_tick_ns();
        let (grown, starts) = grown_by_one(102);
        let mut io = birth_dating_io(grown, starts, Some(90u64.saturating_mul(tick)));
        io.attach_instants = VecDeque::from([
            Some(90u64.saturating_mul(tick)),
            Some(90u64.saturating_mul(tick)),
            Some(110u64.saturating_mul(tick)),
            Some(110u64.saturating_mul(tick)),
        ]);
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_covered(&coordinator);
    }

    /// Births are adopted only in the stop's first (settling) sample. A stopped
    /// group cannot clone, so a thread first seen after the successor re-arm
    /// means something ran under the stop: today's partial, even when its
    /// floored birth is after the last attach (ruling PT-5).
    #[test]
    fn birth_first_seen_after_a_successor_rearm_keeps_partial() {
        let tick = test_tick_ns();
        for attach_tick in [100, 101, 102] {
            let coordinator = birth_first_seen_at(3, 102, attach_tick * tick);
            assert_partial(&coordinator);
        }
    }

    /// Runs one stop whose thread 43 (born at `birth_tick`) is first seen at
    /// sample `first_seen`: 0 settling, 1 the second sample, 2 post-apply,
    /// 3 post-successor-arm. Earlier samples see only the preflight threads.
    fn birth_first_seen_at(first_seen: usize, birth_tick: u64, attach_ns: u64) -> PauseCoordinator {
        let preflight: BTreeMap<u32, u64> = [(41, 50), (42, 50)].into_iter().collect();
        let (grown, starts) = grown_by_one(birth_tick);
        let mut io = birth_dating_io(grown.clone(), starts.clone(), Some(attach_ns));
        io.states = (0..4)
            .map(|sample| {
                Ok(if sample < first_seen {
                    stopped()
                } else {
                    grown.clone()
                })
            })
            .collect();
        io.starts = (0..4)
            .map(|sample| {
                Ok(if sample < first_seen {
                    preflight.clone()
                } else {
                    starts.clone()
                })
            })
            .collect();
        let mut coordinator = birth_dating_coordinator();
        coordinator.service(&mut io).unwrap();
        coordinator
    }

    /// The strict samples admit no new thread (ruling PT-5): a covered birth
    /// first seen at the second or the post-attach sample keeps today's
    /// partial; the same birth first seen while the stop settles confirms.
    #[test]
    fn birth_first_seen_at_a_strict_sample_keeps_partial() {
        let tick = test_tick_ns();
        assert_covered(&birth_first_seen_at(0, 102, 90 * tick));
        for first_seen in [1, 2] {
            let coordinator = birth_first_seen_at(first_seen, 102, 90 * tick);
            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "first seen at sample {first_seen}"
            );
            assert!(!coordinator.expected_tasks.contains_key(&43));
        }
    }

    /// An adopted thread is held to the later samples like a preflight one:
    /// a changed start time (a reused tid) or a running state at a strict
    /// sample keeps today's partial.
    #[test]
    fn adopted_thread_is_held_to_the_strict_samples() {
        let tick = test_tick_ns();
        for change in ["reused", "running"] {
            let (grown, starts) = grown_by_one(102);
            let mut io = birth_dating_io(grown.clone(), starts.clone(), Some(90 * tick));
            if change == "reused" {
                let mut reused = starts;
                reused.insert(43, 103);
                io.starts[1] = Ok(reused);
            } else {
                let mut running = grown;
                running.insert(43, b'R');
                io.states[1] = Ok(running);
            }
            let mut coordinator = birth_dating_coordinator();

            coordinator.service(&mut io).unwrap();

            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "adopted thread {change} at the second sample"
            );
        }
    }

    /// A preflight thread whose start time becomes unreadable at a later
    /// sample can no longer be identified: today's partial.
    #[test]
    fn known_thread_whose_start_becomes_unreadable_keeps_partial() {
        let preflight: BTreeMap<u32, u64> = [(41, 50), (42, 50)].into_iter().collect();
        let mut io = birth_dating_io(stopped(), preflight, Some(90 * test_tick_ns()));
        io.starts[1] = Ok([(41, 50)].into_iter().collect());
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
    }

    /// The covered check itself (ruling PT-3): covered exactly when the
    /// floored birth `start_tick * tick_ns` is strictly after the attach;
    /// equality is not covered, nothing is covered without an instant, and
    /// nothing after a saturated (unreadable-clock) instant.
    #[test]
    fn birth_covered_needs_an_instant_and_a_strictly_later_floor() {
        let tick = test_tick_ns();
        assert!(!birth_covered(102, None));
        assert!(!birth_covered(99, Some(100 * tick)));
        assert!(!birth_covered(100, Some(100 * tick)));
        assert!(!birth_covered(100, Some(100 * tick + 1)));
        assert!(birth_covered(100, Some(100 * tick - 1)));
        assert!(birth_covered(101, Some(100 * tick)));
        assert!(birth_covered(101, Some(100 * tick + tick / 2)));
        assert!(!birth_covered(u64::MAX, Some(u64::MAX)));
        assert!(!birth_covered(u64::MAX / tick, Some(u64::MAX - 1)));
    }

    /// The attach clock keeps the latest completion, stamps it in the boot
    /// clock when the window closes, never moves backward, and fails closed
    /// (nothing dates after it) when the boot clock was unreadable at close.
    #[test]
    fn hook_attach_clock_keeps_the_latest_completion_and_fails_closed() {
        let clock = HookAttachClock::new();
        assert_eq!(clock.completed(), None);

        let before = boot_ns().expect("the boot clock reads");
        drop(clock.open());
        let after = boot_ns().expect("the boot clock reads");
        let stamped = clock.completed().expect("a closed attach is recorded");
        assert!(
            (before..=after).contains(&stamped),
            "{before} <= {stamped} <= {after}"
        );

        let outer = clock.open();
        let inner = clock.open();
        drop(inner);
        assert_eq!(clock.completed(), None, "one attach is still in flight");
        drop(outer);
        assert!(clock.completed().unwrap() >= stamped);

        let latest = clock.completed().unwrap();
        let stale = clock.open();
        std::mem::forget(stale);
        clock.close(Some(1));
        assert_eq!(clock.completed(), Some(latest), "an older stamp never wins");

        let unreadable = clock.open();
        std::mem::forget(unreadable);
        clock.close(None);
        assert_eq!(clock.completed(), Some(u64::MAX));
    }

    /// Start time has tick granularity: a floor equal to the instant (the
    /// birth could be at it) or before it keeps today's partial.
    #[test]
    fn birth_at_or_before_the_attach_tick_keeps_partial() {
        let tick = test_tick_ns();
        let instant = 100u64.saturating_mul(tick);
        for birth_tick in [99, 100] {
            let grown: BTreeMap<u32, u8> =
                [(41, b'T'), (42, b'T'), (43, b'T')].into_iter().collect();
            let starts: BTreeMap<u32, u64> =
                [(41, 50), (42, 50), (43, birth_tick)].into_iter().collect();
            let mut io = birth_dating_io(grown, starts, Some(instant));
            let mut coordinator = birth_dating_coordinator();

            coordinator.service(&mut io).unwrap();

            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "birth at tick {birth_tick} must stay partial"
            );
            assert!(!coordinator.rearming_enabled);
        }
    }

    fn running_42() -> BTreeMap<u32, u8> {
        [(41, b'T'), (42, b'R')].into_iter().collect()
    }

    fn waits(io: &FakeIo) -> usize {
        io.events.iter().filter(|event| **event == "wait").count()
    }

    /// A thread list that cannot be read after the resume: under `auto` the
    /// child is woken again and the recording goes on; a required pause ends
    /// it, as it promises.
    #[test]
    fn an_unreadable_child_after_the_resume_ends_only_a_required_pause() {
        for policy in [PausePolicy::Auto, PausePolicy::Always] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.resume_authorization = Some(None);
            io.states = VecDeque::from([
                Ok(stopped()),
                Ok(stopped()),
                Ok(stopped()),
                Err("cannot read task 42 state".into()),
            ]);
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.successors_left = 0;
            coordinator.arm_for_test();

            let result = coordinator.service(&mut io);

            let resumes = io.events.iter().filter(|event| **event == "resume").count();
            match policy {
                PausePolicy::Always => {
                    assert!(resumes >= 1, "{:?}", io.events);
                    assert!(result.unwrap_err().lifecycle());
                }
                _ => {
                    assert_eq!(resumes, 2, "woken once more: {:?}", io.events);
                    result.unwrap();
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1));
                }
            }
        }
    }
