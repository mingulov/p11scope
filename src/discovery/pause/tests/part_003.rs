
    /// A stop's first sample can catch a thread the group stop has not reached
    /// yet (a loaded host). The coordinator re-samples at the 1 ms cadence,
    /// inside the stop's deadline, until every thread is stopped, then
    /// confirms (ruling PT-3).
    #[test]
    fn first_sample_waits_for_a_running_thread_to_stop() {
        let sleeping: BTreeMap<u32, u8> = [(41, b'S'), (42, b'T')].into_iter().collect();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = VecDeque::from([
            Ok(running_42()),
            Ok(sleeping),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert!(coordinator.rearming_enabled);
    }

    /// The OpenSC shape under load: a newborn worker (born after the last
    /// attach) is still running at the first sample, then stops; it is
    /// covered and the stop confirms.
    #[test]
    fn covered_newborn_running_at_the_first_sample_settles_and_confirms() {
        let tick = test_tick_ns();
        let (grown, starts) = grown_by_one(101);
        let mut first = grown.clone();
        first.insert(43, b'R');
        let mut io = birth_dating_io(grown, starts.clone(), Some(100 * tick));
        io.states.push_front(Ok(first));
        io.starts.push_front(Ok(starts));
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_covered(&coordinator);
    }

    /// The settling is bounded by the stop's existing deadline: a thread still
    /// running when it passes ends the stop partial on the deadline message
    /// (ruling PT-7), after at most one wait per millisecond of the cycle.
    #[test]
    fn thread_still_running_at_the_stop_deadline_keeps_partial() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = std::iter::repeat_with(|| Ok(running_42()))
            .take(2_000)
            .collect();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert!(
            waits(&io) <= (CYCLE_NS / SAMPLE_NS) as usize + 2,
            "{} waits",
            waits(&io)
        );
        assert!(
            !io.states.is_empty(),
            "the deadline, not the script, ended it"
        );
    }

    /// The settling sample itself: a thread still running when the deadline
    /// passes reports the deadline message (ruling PT-7), a first sample
    /// already past the deadline keeps the deadline message, and a failed wait
    /// is a lifecycle failure.
    #[test]
    fn settling_sample_reports_the_deadline_when_it_runs_out_of_time() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            states: std::iter::repeat_with(|| Ok(running_42()))
                .take(2_000)
                .collect(),
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut io, 5 * SAMPLE_NS),
            Err(SettleError::Sample(SampleError::ConfirmationDeadline))
        );
        assert!((4..=6).contains(&waits(&io)), "{} waits", waits(&io));

        let mut late = FakeIo {
            fallback_now: 10,
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut late, 5),
            Err(SettleError::Sample(SampleError::ConfirmationDeadline))
        );

        let mut failing = FakeIo {
            states: VecDeque::from([Ok(running_42())]),
            fail_wait: true,
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut failing, CYCLE_NS),
            Err(SettleError::WaitIo("wait".into()))
        );
    }

    /// The `wait` events immediately before the resume.
    fn waits_before_resume(io: &FakeIo) -> usize {
        let resume = io
            .events
            .iter()
            .position(|event| *event == "resume")
            .expect("the stop resumed");
        io.events[..resume]
            .iter()
            .rev()
            .take_while(|event| **event == "wait")
            .count()
    }

    /// A thread the child starts once resumed dates by its floored tick,
    /// which cannot prove a birth inside the last attach's own tick. The
    /// resume therefore waits, at the 1 ms cadence, until the boot clock has
    /// crossed into the tick after the last completed attach; then every such
    /// birth floors strictly after the attach.
    #[test]
    fn resume_waits_for_the_tick_after_the_last_attach() {
        let tick = test_tick_ns();
        let attach = 100 * tick + tick / 2;
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fallback_attach = Some(attach);
        io.boot_clock = VecDeque::from([Some(attach + 1), Some(101 * tick - 1), Some(101 * tick)]);
        io.fallback_boot = Some(101 * tick + 1);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(waits_before_resume(&io), 2);
        assert!(
            io.boot_clock.is_empty(),
            "the boundary reading ended the wait"
        );
    }

    /// The hold never delays a stop without a reason or past its bound: no
    /// wait once the boot clock is already past the attach's tick, none with
    /// no recorded attach or an unreadable boot clock, and at most one tick of
    /// 1 ms waits when the boot clock never gets there.
    #[test]
    fn resume_hold_is_skipped_or_bounded() {
        let tick = test_tick_ns();
        for (attach, boot, max_waits) in [
            (Some(100 * tick), Some(101 * tick), 0),
            (None, Some(100 * tick), 0),
            (Some(100 * tick), None, 0),
            (
                Some(100 * tick),
                Some(100 * tick),
                (tick / SAMPLE_NS) as usize + 1,
            ),
        ] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.fallback_attach = attach;
            io.fallback_boot = boot;
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(
                coordinator.counters(),
                PauseCounters::confirmed(1),
                "attach {attach:?} boot {boot:?}"
            );
            assert_eq!(
                waits_before_resume(&io),
                max_waits,
                "attach {attach:?} boot {boot:?}"
            );
        }
    }

    /// The hold never costs the stop its deadline: a confirmed stop whose
    /// next 1 ms wait could cross the deadline resumes at once, because a
    /// resume observed late fails the whole run. A birth inside the attach's
    /// tick then stays partial at the next stop, the safe direction.
    #[test]
    fn resume_hold_never_waits_past_the_stop_deadline() {
        let tick = test_tick_ns();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now = [10, 11, 496_999_997].into_iter().map(Ok).collect();
        io.fallback_attach = Some(100 * tick + 1);
        io.fallback_boot = Some(100 * tick + 2);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(waits_before_resume(&io), 0, "{:?}", io.events);
    }

    /// A 1 ms wait started with exactly 1 ms left ends past the deadline once
    /// the resume and the observer's first read follow it, so the hold also
    /// keeps a clock tick of headroom: with 1 ms plus less than a tick left it
    /// resumes at once.
    #[test]
    fn resume_hold_keeps_a_tick_of_headroom_before_the_deadline() {
        let tick = test_tick_ns();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.now = [10, 11, 495_999_999].into_iter().map(Ok).collect();
        io.fallback_attach = Some(100 * tick + 1);
        io.fallback_boot = Some(100 * tick + 2);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(waits_before_resume(&io), 0, "{:?}", io.events);
    }

    /// The hold resumes at once when it cannot read the stop's clock: it has
    /// no way to know the next wait is inside the deadline.
    #[test]
    fn resume_hold_resumes_at_once_without_the_stop_clock() {
        let tick = test_tick_ns();
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fallback_attach = Some(100 * tick);
        io.fallback_boot = Some(100 * tick);
        io.fail_first_now_after_boot = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(waits_before_resume(&io), 0, "{:?}", io.events);
    }

    /// A saturated attach instant has no next tick: nothing to wait for.
    #[test]
    fn resume_hold_skips_a_saturated_attach_instant() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fallback_attach = Some(u64::MAX);
        io.fallback_boot = Some(0);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(waits_before_resume(&io), 0);
    }

    /// A wait that fails inside the hold is a lifecycle failure like every
    /// other wait in the cycle, and the stopped child is still resumed.
    #[test]
    fn a_failed_wait_inside_the_resume_hold_is_lifecycle_and_still_resumes() {
        let tick = test_tick_ns();
        let held = |fail_wait_after| {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.fallback_attach = Some(100 * tick);
            io.fallback_boot = Some(100 * tick);
            io.fail_wait_after = fail_wait_after;
            io
        };
        let mut reference = held(None);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut reference).unwrap();
        let hold_waits = waits_before_resume(&reference);
        assert!(hold_waits > 2);
        let resume = reference
            .events
            .iter()
            .position(|e| *e == "resume")
            .unwrap();
        let waits_before_hold = waits(&FakeIo {
            events: reference.events[..resume - hold_waits].to_vec(),
            ..FakeIo::default()
        });

        let mut io = held(Some(waits_before_hold + 2));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(
            error.lifecycle(),
            "a failed hold wait is lifecycle: {error}"
        );
        assert_eq!(io.waits_done, waits_before_hold + 2);
        let last_wait = io.events.iter().rposition(|e| *e == "wait").unwrap();
        assert!(
            io.events[last_wait..].contains(&"resume"),
            "the child is resumed after the failed wait: {:?}",
            io.events
        );
    }

    /// While the stop settles, a thread still on its way into the stop when
    /// the deadline passes is a late boundary: the deadline message and its
    /// `later_pause_boundary` category, as for a late fully stopped sample.
    #[test]
    fn settling_sample_out_of_time_with_a_thread_on_its_way_reports_the_deadline() {
        for state in *b"RSD" {
            let on_its_way: BTreeMap<u32, u8> = [(41, b'T'), (42, state)].into_iter().collect();
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            let mut io = FakeIo {
                states: VecDeque::from([Ok(on_its_way.clone()), Ok(on_its_way)]),
                ..FakeIo::default()
            };
            assert_eq!(
                coordinator.sample_until_stopped(&mut io, SAMPLE_NS / 2),
                Err(SettleError::Sample(SampleError::ConfirmationDeadline)),
                "state {}",
                state as char
            );
            assert_eq!(waits(&io), 1);
        }
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = std::iter::repeat_with(|| Ok(running_42()))
            .take(600)
            .collect();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        assert!(
            format!("{error}").contains(MSG_PAUSE_CONFIRMATION_DEADLINE),
            "{error}"
        );
    }

    /// The settle loop's sample cap is the deadline's twin: a stop whose
    /// threads are all still on their way into it when the samples run out
    /// reports the deadline message, as when the deadline passes first, while
    /// a thread that can never reach the stop still refuses at once on the
    /// task set.
    #[test]
    fn settle_samples_running_out_report_the_deadline() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            states: std::iter::repeat_with(|| Ok(running_42()))
                .take(2_000)
                .collect(),
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut io, u64::MAX / 2),
            Err(SettleError::Sample(SampleError::ConfirmationDeadline))
        );
        assert_eq!(waits(&io), MAX_SETTLE_SAMPLES as usize + 1);

        let unreachable: BTreeMap<u32, u8> = [(41, b'T'), (42, b'Z')].into_iter().collect();
        let mut io = FakeIo {
            states: std::iter::repeat_with(|| Ok(unreachable.clone()))
                .take(2_000)
                .collect(),
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut io, u64::MAX / 2),
            Err(SettleError::Sample(SampleError::TaskSetChanged))
        );
        assert_eq!(waits(&io), 0);
    }

    /// The other direction: a strict sample with a running thread, and a
    /// settling sample with a thread that can never reach the stop, keep the
    /// task-set refusal even past the deadline (ruling PT-6).
    #[test]
    fn late_strict_or_unreachable_samples_keep_the_task_set_refusal() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            states: VecDeque::from([Ok(running_42())]),
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_stopped(&mut io, 0),
            Err(SampleError::TaskSetChanged)
        );
        for state in *b"ZXxt" {
            let unreachable: BTreeMap<u32, u8> = [(41, b'T'), (42, state)].into_iter().collect();
            let mut io = FakeIo {
                states: VecDeque::from([Ok(unreachable)]),
                ..FakeIo::default()
            };
            assert_eq!(
                coordinator.sample_until_stopped(&mut io, 0),
                Err(SettleError::Sample(SampleError::TaskSetChanged)),
                "state {}",
                state as char
            );
            assert_eq!(waits(&io), 0);
        }
    }

    /// While the stop settles, only a thread on its way into the stop (`R`,
    /// `S` or `D`) is waited for. A zombie, a dead or a traced thread can never
    /// reach the group stop: today's partial at once, without re-sampling
    /// (ruling PT-5).
    #[test]
    fn settling_fails_fast_on_a_state_that_cannot_reach_the_stop() {
        for state in *b"ZXxt" {
            let mut io = successful_io(vec![record(10, 0, false)]);
            let unreachable: BTreeMap<u32, u8> = [(41, b'T'), (42, state)].into_iter().collect();
            io.states = std::iter::repeat_with(|| Ok(unreachable.clone()))
                .take(2_000)
                .collect();
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_partial(&coordinator);
            assert_eq!(io.state_reads, 1, "state {}", state as char);
        }
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = VecDeque::from([
            Ok([(41, b'D'), (42, b'T')].into_iter().collect()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    /// A settling sample that finds every thread stopped but lands after the
    /// deadline (an overslept wait on a loaded host) is a late boundary, not a
    /// task-set change: it keeps the deadline message and its
    /// `later_pause_boundary` category.
    #[test]
    fn settled_but_late_first_sample_reports_the_deadline() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        let mut io = FakeIo {
            states: VecDeque::from([Ok(running_42()), Ok(stopped())]),
            ..FakeIo::default()
        };
        assert_eq!(
            coordinator.sample_until_stopped(&mut io, SAMPLE_NS / 2),
            Err(SettleError::Sample(SampleError::ConfirmationDeadline))
        );
        assert_eq!(waits(&io), 1);
        assert_eq!(
            SampleError::ConfirmationDeadline.cause(),
            PauseDiagnostic::LaterPauseBoundary
        );
    }

    /// A thread that vanishes while the stop settles changes the task set:
    /// today's partial, without waiting out the deadline.
    #[test]
    fn thread_vanishing_while_the_stop_settles_keeps_partial() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.states = VecDeque::from([
            Ok(running_42()),
            Ok([(41, b'T')].into_iter().collect()),
            Ok(stopped()),
            Ok(stopped()),
            Ok(stopped()),
        ]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_partial(&coordinator);
        assert!(waits(&io) < 10, "{} waits", waits(&io));
    }

    /// Only the first sample settles. Once every thread was seen stopped, a
    /// thread seen running at the second (pre-apply), the post-apply or the
    /// post-successor-arm sample was continued under the stop: today's
    /// partial, no re-sampling.
    #[test]
    fn thread_running_after_the_stop_was_seen_stopped_keeps_partial() {
        for running_at in [1usize, 2, 3] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            let mut states: VecDeque<_> = (0..6).map(|_| Ok(stopped())).collect();
            states[running_at] = Ok(running_42());
            io.states = states;
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "running at sample {running_at}"
            );
        }
    }

    /// A new thread whose start time cannot be read cannot be dated: the stop
    /// keeps today's partial.
    #[test]
    fn thread_with_unreadable_start_keeps_partial() {
        let tick = test_tick_ns();
        let instant = 100u64.saturating_mul(tick);
        let grown: BTreeMap<u32, u8> = [(41, b'T'), (42, b'T'), (43, b'T')].into_iter().collect();
        let starts: BTreeMap<u32, u64> = [(41, 50), (42, 50)].into_iter().collect();
        let mut io = birth_dating_io(grown, starts, Some(instant));
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled);
    }

    /// Thread identity is the (tid, start time) pair: an expected tid with a
    /// different start time is a new thread, and an older start keeps today's
    /// partial even though the tid set is unchanged.
    #[test]
    fn reused_tid_with_older_start_keeps_partial() {
        let tick = test_tick_ns();
        let instant = 100u64.saturating_mul(tick);
        let starts: BTreeMap<u32, u64> = [(41, 49), (42, 50)].into_iter().collect();
        let mut io = birth_dating_io(stopped(), starts, Some(instant));
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled);
    }

    /// A reused tid keeps today's partial whatever its start time: even a
    /// start well after the last attach does not adopt a tid the preflight
    /// already knew.
    #[test]
    fn reused_tid_with_newer_start_keeps_partial() {
        let tick = test_tick_ns();
        let instant = 100u64.saturating_mul(tick);
        let starts: BTreeMap<u32, u64> = [(41, 150), (42, 50)].into_iter().collect();
        let mut io = birth_dating_io(stopped(), starts, Some(instant));
        let mut coordinator = birth_dating_coordinator();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert!(!coordinator.rearming_enabled);
    }

    /// The start-time reader reports `/proc` field 22 and orders a real birth:
    /// a freshly spawned process dates between two boot-clock checkpoints.
    /// The crafted lines pin the field index (past a comm containing `)`)
    /// and the truncation failure the sampler maps to an error.
    #[test]
    fn task_start_reader_reports_field_22_and_orders_a_real_birth() {
        let line = b"123 (a)b) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20";
        assert_eq!(parse_task_start(line), Some(19));
        assert_eq!(parse_task_start(b"123 (a) R 1 2"), None);
        assert_eq!(parse_task_start(b"missing delimiter"), None);

        let tick = test_tick_ns();
        let boot_before = boot_ns().expect("the boot clock reads");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let samples = read_task_samples(child.id()).expect("task samples read");
        let boot_after = boot_ns().expect("the boot clock reads");
        let leader = samples.get(&child.id()).and_then(|sample| sample.start);
        child.kill().unwrap();
        child.wait().unwrap();

        let leader = leader.expect("the leader dates its own birth");
        assert!(
            leader.saturating_mul(tick) <= boot_after.saturating_add(tick),
            "birth tick {leader} starts after the read"
        );
        assert!(
            leader.saturating_add(1).saturating_mul(tick) > boot_before,
            "birth tick {leader} ends before the spawn"
        );
    }

    /// The helper's SIGSTOP is asynchronous: under host load the target is
    /// still running when the first sample reads it, and the stop lands
    /// milliseconds later. The same task set reporting `R` and then `T` is
    /// delivery latency, not a changed child, so the proof waits for the
    /// stop within its causal deadline instead of failing the cycle.
    #[test]
    fn a_stop_still_landing_confirms_once_every_task_reports_stopped() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let landing: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from([Ok(landing.clone()), Ok(landing), Ok(stopped())]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert!(
            io.events.iter().filter(|event| **event == "wait").count() >= 2,
            "the proof waits for delivery: {:?}",
            io.events
        );
    }

    /// Delivery tolerance never covers a changed child: paranoia about new or
    /// vanished tasks fails the sample immediately, without spending the
    /// causal deadline waiting for a task set that is already wrong.
    #[test]
    fn a_changed_task_set_fails_without_waiting_for_delivery() {
        for tasks in [
            [(41, b'T'), (42, b'T'), (43, b'T')].into_iter().collect(),
            [(41, b'T')].into_iter().collect(),
        ] {
            let mut io = successful_io(vec![record(10, 0, false)]);
            io.states = VecDeque::from([Ok(tasks)]);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(coordinator.counters(), PauseCounters::partial(1));
            assert_eq!(
                io.events.iter().filter(|event| **event == "wait").count(),
                0,
                "a changed task set fails fast"
            );
        }
    }

    /// Delivery tolerance covers only a task still on its way to the stop
    /// (R/S/D): a zombie, a dead task or a tracing stop at the first
    /// sample will never become `T`, so the sample fails at once, without
    /// spending the causal deadline waiting for delivery.
    #[test]
    fn a_task_outside_r_s_d_t_fails_without_waiting_for_delivery() {
        for state in *b"ZXt" {
            let mut io = successful_io(vec![record(10, 0, false)]);
            let tasks: BTreeMap<u32, u8> = [(41, state), (42, b'T')].into_iter().collect();
            io.states = VecDeque::from([Ok(tasks)]);
            let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
            coordinator.arm_for_test();

            coordinator.service(&mut io).unwrap();

            assert_eq!(
                coordinator.counters(),
                PauseCounters::partial(1),
                "state {}",
                state as char
            );
            assert_eq!(
                io.events.iter().filter(|event| **event == "wait").count(),
                0,
                "state {} fails fast",
                state as char
            );
        }
    }

    /// Delivery tolerance ends at the first sample: a task running again
    /// after stopped samples means SIGCONT, not a late SIGSTOP, so the
    /// later samples never wait out a re-stop (SIGTTIN, Ctrl-Z). Staged
    /// `[stopped, stopped, running, stopped...]` ends partial, not
    /// confirmed.
    #[test]
    fn a_task_running_after_stopped_samples_is_sigcont_not_delivery() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let running: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(running), Ok(stopped())]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
    }

    /// The delivery wait's own failure is a lifecycle failure like every
    /// other wait in the cycle, not an unconfirmed pause.
    #[test]
    fn a_failed_delivery_wait_is_a_lifecycle_failure() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.fail_wait = true;
        let running: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from([Ok(running)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle(), "a failed wait is lifecycle: {error}");
    }

    /// A child that never stops (every sample reports it running) cannot
    /// confirm: the delivery wait ends at the confirmation deadline, which
    /// `always` refuses as a required pause failure.
    #[test]
    fn a_stop_that_never_lands_fails_on_the_confirmation_deadline() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let running: BTreeMap<u32, u8> = [(41, b'R'), (42, b'T')].into_iter().collect();
        io.states = VecDeque::from(vec![Ok(running); 600]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.required());
        assert!(
            format!("{error}").contains(MSG_PAUSE_CONFIRMATION_DEADLINE),
            "a running child fails on the deadline, not the task set: {error}"
        );
    }

    #[test]
    fn coalesced_outcome_a_uses_one_deadline_one_owner_and_one_resume() {
        let winner = record(10, 0, false);
        let sibling = of_another_thread(record(5, COALESCED_NO_HELPER_RC, true));
        let mut io = successful_io(vec![winner, sibling]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert_eq!(io.applied.len(), 2);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert!(!coordinator.is_armed(), "outcome A must not invent owner 2");
    }

    #[test]
    fn coalesced_before_winner_keeps_the_winner_deadline() {
        let winner = record(10, 0, false);
        let sibling = of_another_thread(record(5, COALESCED_NO_HELPER_RC, true));
        let mut io = successful_io(vec![sibling, winner]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(io.applied.len(), 2);
        assert_eq!(coordinator.counters(), PauseCounters::partial(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    fn of_another_thread(mut record: DiscoveryRecord) -> DiscoveryRecord {
        record.pid_tgid += 1;
        record
    }

    /// Queues the next stop of an armed owned epoch: the kernel's REQUESTED
    /// authorization and the one winner record the stopping hook produced.
    fn queue_next_stop(io: &mut FakeIo) {
        io.authorization = Some(PAUSE_REQUESTED);
        let next = record(io.fallback_now, 0, false);
        io.queue
            .extend([Ok(Some(DiscoveryItem::Record(next))), Ok(None), Ok(None)]);
    }

    /// GT-4 (H-4). `run --pause auto` confirmed 2/2 stops and still missed the
    /// session setup calls and ~0.7 s of the loop: the two stops were the
    /// startup loader hits, and after them nothing was armed until the next
    /// frame. The child's `dlopen` (RT_ADD, RT_CONSISTENT) and the
    /// `C_GetFunctionList` return that publishes the provider's table then ran
    /// unpaused, and every call before the next frame applied the table was
    /// lost. Each confirmed stop now keeps the owned epoch armed for the next
    /// pause-eligible event, so the table is attached while the child is
    /// still stopped at its publication.
    #[test]
    fn every_confirmed_stop_keeps_the_owned_epoch_armed_for_the_next() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        // Startup RT_CONSISTENT, then the provider's dlopen RT_ADD and
        // RT_CONSISTENT, then its C_GetFunctionList return.
        for stop in 2..=5 {
            assert!(coordinator.is_armed(), "stop {stop} finds the epoch armed");
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
        }

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(5));
        assert!(
            coordinator.is_armed(),
            "the next pause-eligible event is stopped too"
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            5
        );
    }

    #[test]
    fn the_successor_chain_is_bounded_and_a_fresh_arm_restores_it() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert!(coordinator.is_armed());
        assert_eq!(io.authorization, Some(PAUSE_ARMED));

        let mut stops = 1;
        while coordinator.is_armed() {
            // The successor's own window: a record this arm could have
            // produced, not one left over from before it.
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
            stops += 1;
            assert!(stops <= usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        }

        assert_eq!(stops, usize::from(MAX_SUCCESSORS_PER_ARM) + 1);
        assert_eq!(
            coordinator.counters(),
            PauseCounters::confirmed(stops as u64)
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            stops
        );
        assert_eq!(io.authorization, None, "the last stop installs nothing");
        assert_eq!(
            io.unpaused_publications, 0,
            "nothing was left unpublished, so nothing is reported"
        );

        // The next frame's fresh arm restores the whole chain.
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
        queue_next_stop(&mut io);
        coordinator.service(&mut io).unwrap();
        assert!(coordinator.is_armed());
    }

    /// The bound is honest: a chain that ends while the owned child still has
    /// an unpublished provider table says so, because calls made before the
    /// next frame attaches it may go unobserved.
    #[test]
    fn a_chain_that_ends_with_a_table_unpublished_reports_the_gap() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.publication_pending = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert_eq!(io.unpaused_publications, 0, "the chain continues");
        while coordinator.is_armed() {
            queue_next_stop(&mut io);
            coordinator.service(&mut io).unwrap();
        }

        assert_eq!(io.unpaused_publications, 1);
        assert_eq!(coordinator.counters().partial, 0, "every stop confirmed");
    }

    #[test]
    fn unconsumed_armed_successor_cleanup_preserves_successor_debt() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();
        assert_eq!(io.authorization, Some(PAUSE_ARMED));

        coordinator.cleanup(&mut io).unwrap();

        // The confirmed cycle's normal resume plus the cleanup removal's
        // protective resume: a hook may have won inside that removal while
        // the successor arm was live.
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2,
            "a bare successor-only debt is cleared when its ARMED state is removed"
        );
        assert_eq!(io.authorization, None);
    }
