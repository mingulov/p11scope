
    struct ScriptedIo {
        ready: bool,
        birth: u64,
        leader_state: u8,
        tids: Vec<Result<u32, ()>>,
        worker: TaskStat,
        tgid: u32,
        post_flags: Option<u32>,
        reads: usize,
    }
    impl ExitIo for ScriptedIo {
        type Tasks = std::vec::IntoIter<Result<u32, ()>>;
        type Member = ();
        fn group_exited(&mut self) -> Result<bool, ()> {
            Ok(self.ready)
        }
        fn leader(&mut self) -> Result<TaskStat, ()> {
            Ok(TaskStat {
                birth: self.birth,
                state: self.leader_state,
                flags: PF_EXITING,
            })
        }
        fn tasks(&mut self) -> Result<Self::Tasks, ()> {
            Ok(self.tids.clone().into_iter())
        }
        fn hinted_member(&mut self, _: u32) -> Result<TaskStat, ()> {
            Ok(self.worker)
        }
        fn open_member(&mut self, _: u32) -> Result<Self::Member, ()> {
            Ok(())
        }
        fn member(&mut self, _: &Self::Member) -> Result<TaskStat, ()> {
            self.reads += 1;
            let mut stat = self.worker;
            if self.reads > 1 {
                stat.flags = self.post_flags.unwrap_or(stat.flags);
            }
            Ok(stat)
        }
        fn member_tgid(&mut self, _: &Self::Member) -> Result<u32, ()> {
            Ok(self.tgid)
        }
    }
    fn io() -> ScriptedIo {
        ScriptedIo {
            ready: false,
            birth: 500,
            leader_state: b'Z',
            tids: vec![Ok(7), Ok(8)],
            worker: TaskStat {
                birth: 600,
                state: b'S',
                flags: 0,
            },
            tgid: 7,
            post_flags: None,
            reads: 0,
        }
    }
    fn observe(io: &mut ScriptedIo) -> LeaderExitObservation {
        observe_with(
            io,
            7,
            500,
            &mut LeaderExitReadBudget::new(128, Instant::now() + Duration::from_secs(1)),
        )
    }
    #[test]
    fn normal_single_thread_exit_waits_for_original_pidfd() {
        let mut source = io();
        source.tids = vec![Ok(7)];
        source.leader_state = b'R';
        assert_eq!(observe(&mut source), LeaderExitObservation::Unresolved);
        source.ready = true;
        assert_eq!(observe(&mut source), LeaderExitObservation::GroupExited);
    }
    #[test]
    fn early_hook_with_live_nonleader_waits_for_zombie_boundary() {
        let mut source = io();
        source.leader_state = b'R';
        assert_eq!(observe(&mut source), LeaderExitObservation::Unresolved);
        source.leader_state = b'Z';
        assert_eq!(observe(&mut source), LeaderExitObservation::LiveNonleader);
    }
    #[test]
    fn only_same_group_nonexiting_worker_proves_survival() {
        assert_eq!(observe(&mut io()), LeaderExitObservation::LiveNonleader);
        for (state, flags) in [(b'Z', 0), (b'X', 0), (b'R', PF_EXITING), (b'?', 0)] {
            let mut source = io();
            source.worker.state = state;
            source.worker.flags = flags;
            assert_eq!(observe(&mut source), LeaderExitObservation::Unresolved);
        }
        let mut wrong_group = io();
        wrong_group.tgid = 9;
        assert_eq!(observe(&mut wrong_group), LeaderExitObservation::Unresolved);
        let mut reused = io();
        reused.birth = 501;
        assert_eq!(observe(&mut reused), LeaderExitObservation::Unresolved);
        let mut exiting = io();
        exiting.post_flags = Some(PF_EXITING);
        assert_eq!(observe(&mut exiting), LeaderExitObservation::Unresolved);
    }
    #[test]
    fn read_and_time_bounds_never_become_survivor_proof() {
        for remaining in [0, 1, 3, 6, 9] {
            assert_eq!(
                observe_with(
                    &mut io(),
                    7,
                    500,
                    &mut LeaderExitReadBudget::new(
                        remaining,
                        Instant::now() + Duration::from_secs(1)
                    )
                ),
                LeaderExitObservation::Unresolved
            );
        }
        assert_eq!(
            observe_with(
                &mut io(),
                7,
                500,
                &mut LeaderExitReadBudget::new(128, Instant::now())
            ),
            LeaderExitObservation::Unresolved
        );
    }

    struct ScriptedFinalExit {
        exited: bool,
        leader: ExitingTask,
        members: Vec<(u32, Result<Option<ExitingTask>, ()>)>,
        reused_leader_after_walk: bool,
        leader_reads: usize,
        late_member: Option<u32>,
        reused_member: Option<(u32, ExitingTask)>,
        resurrected: Option<(u32, ExitingTask)>,
        gone_at_reread: Option<u32>,
        /// Seen in the first walk, released before the closing listing
        /// (omitted there, its held re-read fails).
        released_after_walk: Option<u32>,
        /// Listed twice by the closing listing.
        duplicate_in_closing: Option<u32>,
        /// The group's unreleased thread count every leader stat reports.
        leader_threads: u32,
        tgid: u32,
        listings: usize,
    }
    impl FinalExitIo for ScriptedFinalExit {
        type Tasks = std::vec::IntoIter<Result<u32, ()>>;
        type Member = u32;
        fn group_exited(&mut self) -> Result<bool, ()> {
            Ok(self.exited)
        }
        fn leader(&mut self) -> Result<ExitingTask, ()> {
            self.leader_reads += 1;
            let mut leader = self.leader;
            leader.threads = Some(self.leader_threads);
            if self.reused_leader_after_walk && self.leader_reads > 1 {
                leader.stat.birth += 1;
            }
            Ok(leader)
        }
        fn tasks(&mut self) -> Result<Self::Tasks, ()> {
            self.listings += 1;
            let mut tids = vec![Ok(7)];
            tids.extend(self.members.iter().filter_map(|(tid, task)| {
                // A released thread leaves the task list: the closing
                // listing omits it unless a new thread reused the tid
                // (scripted via `resurrected`).
                if self.listings > 1
                    && ((matches!(task, Ok(None))
                        && Some(*tid) != self.resurrected.map(|(resurrected, _)| resurrected))
                        || Some(*tid) == self.released_after_walk)
                {
                    None
                } else {
                    Some(Ok(*tid))
                }
            }));
            if self.listings > 1 {
                tids.extend(self.late_member.map(Ok));
                tids.extend(self.duplicate_in_closing.map(Ok));
                if let Some((resurrected, _)) = self.resurrected
                    && !self
                        .members
                        .iter()
                        .any(|(member, _)| *member == resurrected)
                {
                    tids.push(Ok(resurrected));
                }
            }
            Ok(tids.into_iter())
        }
        fn open_member(&mut self, tid: u32) -> Result<Option<Self::Member>, ()> {
            if tid == 7 {
                return Ok(Some(7));
            }
            match self.members.iter().find(|(member, _)| *member == tid) {
                Some((_, Ok(None))) => Ok(None),
                Some((_, Err(()))) => Err(()),
                Some((_, Ok(Some(_)))) => Ok(Some(tid)),
                None => Err(()),
            }
        }
        fn member(&mut self, member: &Self::Member) -> Result<ExitingTask, ()> {
            let tid = *member;
            if tid == 7 {
                return Ok(self.leader);
            }
            if self.listings > 1 && Some(tid) == self.released_after_walk {
                return Err(());
            }
            // A seen tid listed in the closing listing but released
            // before its re-read, after creating a child the closing
            // walk never lists: the held re-read fails and must fail
            // the proof closed.
            if self.listings > 1 && Some(tid) == self.gone_at_reread {
                return Err(());
            }
            // A tid recycled between the two listings: the first walk
            // reads the old past (or gone) member, the closing re-read
            // sees the live new thread under the same tid. Held task
            // directories pin the number against this reuse; the script
            // keeps the birth/liveness check as defense in depth.
            if self.listings > 1 {
                if let Some((reused, fresh)) = self.reused_member
                    && tid == reused
                {
                    return Ok(fresh);
                }
                if let Some((resurrected, fresh)) = self.resurrected
                    && tid == resurrected
                {
                    return Ok(fresh);
                }
            }
            match self.members.iter().find(|(member, _)| *member == tid) {
                Some((_, Ok(Some(task)))) => Ok(*task),
                Some((_, Ok(None))) | Some((_, Err(()))) | None => Err(()),
            }
        }
        fn task_tgid(&mut self, _member: &Self::Member) -> Result<u32, ()> {
            Ok(self.tgid)
        }
    }
    fn task(state: u8, flags: u32) -> ExitingTask {
        ExitingTask {
            stat: TaskStat {
                birth: 500,
                state,
                flags,
            },
            threads: None,
        }
    }
    fn dying_group() -> ScriptedFinalExit {
        ScriptedFinalExit {
            exited: false,
            leader: task(b'Z', PF_EXITING),
            members: vec![
                (8, Ok(Some(task(b'R', PF_EXITING)))),
                (9, Ok(Some(task(b'X', 0)))),
                (10, Ok(None)),
            ],
            reused_leader_after_walk: false,
            leader_reads: 0,
            late_member: None,
            reused_member: None,
            resurrected: None,
            gone_at_reread: None,
            released_after_walk: None,
            duplicate_in_closing: None,
            // The zombie leader plus the unreleased members 8 and 9.
            leader_threads: 3,
            tgid: 7,
            listings: 0,
        }
    }
    fn final_exit(io: &mut ScriptedFinalExit) -> bool {
        final_exit_with(io, 7, 500, &mut LeaderExitReadBudget::for_test(512))
    }
    #[test]
    fn group_past_user_mode_is_in_final_exit() {
        assert!(final_exit(&mut dying_group()));
        let mut single = dying_group();
        single.members.clear();
        single.leader_threads = 1;
        single.leader = task(b'Z', PF_EXITING);
        assert!(final_exit(&mut single), "a single zombie leader");
        // A single task still in do_exit is not a census proof (see
        // `a_leader_not_yet_a_zombie_never_proves_the_census`).
        single.leader = task(b'R', PF_EXITING);
        assert!(!final_exit(&mut single), "a single task still in do_exit");
        let mut exited = dying_group();
        exited.exited = true;
        exited.leader = task(b'S', 0);
        assert!(
            final_exit(&mut exited),
            "the original pidfd proves it outright"
        );
    }
    #[test]
    fn any_task_still_in_user_mode_keeps_the_group_live() {
        // A leader that left by pthread_exit while a worker runs.
        let mut worker = dying_group();
        worker.members.push((11, Ok(Some(task(b'S', 0)))));
        assert!(!final_exit(&mut worker));
        // An exec kill: the execing leader stays live.
        let mut exec = dying_group();
        exec.leader = task(b'R', 0);
        assert!(!final_exit(&mut exec));
        // An unreadable member is never proof.
        let mut unreadable = dying_group();
        unreadable.members.push((11, Err(())));
        assert!(!final_exit(&mut unreadable));
    }
    #[test]
    fn reused_leader_and_budgets_never_prove_final_exit() {
        let mut reused = dying_group();
        reused.leader.stat.birth = 501;
        assert!(!final_exit(&mut reused));
        let mut reused_late = dying_group();
        reused_late.reused_leader_after_walk = true;
        assert!(!final_exit(&mut reused_late));
        for units in [0, 1, 2, 4, 8] {
            assert!(
                !final_exit_with(
                    &mut dying_group(),
                    7,
                    500,
                    &mut LeaderExitReadBudget::for_test(units)
                ),
                "{units}"
            );
        }
    }
    type ScriptedClock = std::rc::Rc<std::cell::Cell<(Instant, Duration)>>;

    /// A dying group whose every leader read takes `wall` and `cpu`.
    struct SlowFinalExit {
        group: ScriptedFinalExit,
        clock: ScriptedClock,
        wall: Duration,
        cpu: Duration,
    }
    impl FinalExitIo for SlowFinalExit {
        type Tasks = std::vec::IntoIter<Result<u32, ()>>;
        type Member = u32;
        fn group_exited(&mut self) -> Result<bool, ()> {
            self.group.group_exited()
        }
        fn leader(&mut self) -> Result<ExitingTask, ()> {
            let (wall, cpu) = self.clock.get();
            self.clock.set((wall + self.wall, cpu + self.cpu));
            self.group.leader()
        }
        fn tasks(&mut self) -> Result<Self::Tasks, ()> {
            self.group.tasks()
        }
        fn open_member(&mut self, tid: u32) -> Result<Option<Self::Member>, ()> {
            self.group.open_member(tid)
        }
        fn member(&mut self, member: &Self::Member) -> Result<ExitingTask, ()> {
            self.group.member(member)
        }
        fn task_tgid(&mut self, member: &Self::Member) -> Result<u32, ()> {
            self.group.task_tgid(member)
        }
    }
    fn scripted_clock() -> ScriptedClock {
        ScriptedClock::new(std::cell::Cell::new((
            Instant::now(),
            Duration::from_millis(5),
        )))
    }
    /// The verdict when a leader read takes `wall_ms` and `cpu_ms`, for a
    /// caller whose own deadline is `left_ms` away.
    fn slow_final_exit(wall_ms: u64, cpu_ms: u64, left_ms: u64) -> bool {
        slow_final_exit_at(&scripted_clock(), wall_ms, cpu_ms, Duration::from_millis(left_ms))
    }
    fn slow_final_exit_at(clock: &ScriptedClock, wall_ms: u64, cpu_ms: u64, left: Duration) -> bool {
        let mut work = LeaderExitReadBudget::final_exit_proof_with(
            Clock::Scripted(clock.clone()),
            left,
            None,
        );
        final_exit_with(
            &mut SlowFinalExit {
                group: dying_group(),
                clock: clock.clone(),
                wall: Duration::from_millis(wall_ms),
                cpu: Duration::from_millis(cpu_ms),
            },
            7,
            500,
            &mut work,
        )
    }
    #[test]
    fn a_lost_cpu_does_not_end_the_proof_but_work_and_blocked_reads_do() {
        const NO_DEADLINE: u64 = 60_000;
        assert!(slow_final_exit(0, 0, NO_DEADLINE));
        assert!(slow_final_exit(100, 0, NO_DEADLINE), "the CPU was away");
        assert!(!slow_final_exit(20, 20, NO_DEADLINE), "20 ms of work");
        assert!(!slow_final_exit(250, 0, NO_DEADLINE), "a blocked read");
        assert!(!slow_final_exit(100, 0, 100), "the caller's deadline");
    }
    #[test]
    fn a_proof_past_its_callers_deadline_still_has_its_own_time() {
        assert!(slow_final_exit(9, 0, 0), "18 ms after the deadline");
        assert!(!slow_final_exit(20, 0, 0));
    }
    #[test]
    fn a_slow_record_spends_only_the_shared_time_of_a_series() {
        let clock = scripted_clock();
        let mut series = FinalExitSeries::with_clock(Clock::Scripted(clock.clone()));
        let mut prove =
            |wall_ms| series.prove(|left| slow_final_exit_at(&clock, wall_ms, 0, left));
        assert!(prove(100), "the first lost the CPU and is proven");
        assert!(!prove(250), "a blocked read spends the rest");
        for _ in 0..5 {
            assert!(prove(9), "a later record keeps its own 20 ms");
        }
        assert!(!prove(20), "and has no more than that");
    }
    #[test]
    fn a_final_exit_proof_keeps_its_unit_limit() {
        let mut work = LeaderExitReadBudget::for_final_exit_proof(None);
        assert!(!work.spend(1025));
        assert!(work.spend(1024));
        assert!(!work.spend(1));
    }
    #[test]
    fn pending_sigkill_alone_and_late_threads_never_prove_final_exit() {
        // A task that only has a fatal signal pending is still in user
        // mode until the kernel takes it: running, sleeping or stopped.
        for state in *b"RSDT" {
            let mut pending = dying_group();
            pending.members.push((11, Ok(Some(task(state, 0)))));
            assert!(!final_exit(&mut pending), "{}", state as char);
        }
        // A thread created while the first listing ran fails the proof.
        let mut late = dying_group();
        late.late_member = Some(12);
        assert!(!final_exit(&mut late));
        assert_eq!(late.listings, 2, "the task list is read twice");
        let parsed =
            parse_exiting_task("7 (x) R 1 7 7 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0")
                .unwrap();
        assert_eq!(parsed.stat.birth, 500);
        assert!(!parsed.past_user_mode());
        assert!(
            parse_exiting_task("7 (x").is_err(),
            "a torn stat is not proof"
        );
    }
    #[test]
    fn reused_member_tid_backed_by_a_live_thread_never_proves_final_exit() {
        // A member tid released after its past read and recycled by a
        // live new thread before the closing listing: the tid is
        // already in the seen set, but the birth changed and the new
        // thread runs user code, so the proof must fail.
        let mut reused = dying_group();
        reused.reused_member = Some((
            8,
            ExitingTask {
                stat: TaskStat {
                    birth: 501,
                    state: b'S',
                    flags: 0,
                },
                threads: None,
            },
        ));
        assert!(
            !final_exit(&mut reused),
            "a recycled member tid with a live new thread keeps the group unproven"
        );
        assert_eq!(reused.listings, 2, "the task list is read twice");
        // A tid that was already gone in the first walk and reappears
        // in the closing listing is a new thread, never the released
        // one.
        let mut resurrected = dying_group();
        resurrected.resurrected = Some((
            10,
            ExitingTask {
                stat: TaskStat {
                    birth: 502,
                    state: b'S',
                    flags: 0,
                },
                threads: None,
            },
        ));
        assert!(
            !final_exit(&mut resurrected),
            "a gone tid that reappears is a new thread"
        );
        // A member that left this group between the two listings fails
        // the proof even when its birth and state still read past.
        let mut foreign = dying_group();
        foreign.tgid = 9;
        assert!(
            !final_exit(&mut foreign),
            "a member outside this group keeps the proof unproven"
        );
    }
    #[test]
    fn listed_member_gone_at_the_closing_re_read_after_spawning_keeps_the_group_unproven() {
        // A seen tid listed in the closing listing, released before
        // its re-read after creating a child the closing walk never
        // lists (created after the last directory read): the held
        // re-read fails while a live thread runs, so the proof must
        // fail. Accepting the release would prove an exit with a live
        // creator's child unlisted.
        let mut gone = dying_group();
        gone.gone_at_reread = Some(8);
        assert!(
            !final_exit(&mut gone),
            "a listed-but-gone member after child creation keeps the group unproven"
        );
        assert_eq!(gone.listings, 2, "the task list is read twice");
    }
    /// A non-leader `exec` moves the leader's struct pid (the TGID) to
    /// the execing thread and copies the leader's start time into it
    /// (`fs/exec.c` `de_thread`), so the held leader directory follows
    /// the new task: birth and `Tgid` still match, and once that task
    /// leaves by a thread exit it reads past. A live thread it created
    /// after the closing listing is in neither listing; only the
    /// group's unreleased-thread count shows it, so the proof must fail.
    #[test]
    fn non_leader_exec_with_an_unlisted_live_thread_keeps_the_group_unproven() {
        let exec = || {
            let mut exec = dying_group();
            // Member 8 was seen past, then released before the closing
            // listing (the exec reaps every other thread).
            exec.members = vec![(8, Ok(Some(task(b'R', PF_EXITING))))];
            exec.released_after_walk = Some(8);
            exec
        };
        let mut live = exec();
        // The execing thread, now the zombie leader, plus its live,
        // unlisted thread.
        live.leader_threads = 2;
        assert!(
            !final_exit(&mut live),
            "an exec-transferred leader with an unlisted live thread keeps the group unproven"
        );
        // Healthy twin: the zombie leader is the group's only thread.
        let mut alone = exec();
        alone.leader_threads = 1;
        assert!(
            final_exit(&mut alone),
            "a zombie leader alone in its group is the final exit"
        );
    }

    /// The thread count read with the zombie leader must be fully
    /// accounted for by distinct held members still present after it:
    /// an extra unreleased thread, a duplicated listing entry, or a
    /// leader released mid-read never proves the exit.
    #[test]
    fn thread_census_must_account_for_every_unreleased_thread() {
        assert!(final_exit(&mut dying_group()), "the exact census proves");
        let mut extra = dying_group();
        extra.leader_threads = 4;
        assert!(
            !final_exit(&mut extra),
            "an unlisted unreleased thread keeps the group unproven"
        );
        let mut duplicate = dying_group();
        duplicate.leader_threads = 4;
        duplicate.duplicate_in_closing = Some(8);
        assert!(
            !final_exit(&mut duplicate),
            "a member listed twice counts once"
        );
        let mut released = dying_group();
        released.leader_threads = 0;
        assert!(
            !final_exit(&mut released),
            "a count read after the leader's release is no census"
        );
        let parsed =
            parse_exiting_task("7 (x) Z 1 7 7 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 3 0 500 0 0")
                .unwrap();
        assert_eq!(parsed.threads, Some(3), "stat field 20");
        let torn =
            parse_exiting_task("7 (x) Z 1 7 7 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 x 0 500 0 0")
                .unwrap();
        assert_eq!(torn.threads, None, "a malformed count is no count");
    }

    /// The count is read after the state field but before the flags
    /// word, so only a dead state (zombie) proves the census: a leader
    /// still in `do_exit` could have created a thread between the two
    /// fields. Such a group stays unproven until the leader is a zombie
    /// (or the pidfd reports the end).
    #[test]
    fn a_leader_not_yet_a_zombie_never_proves_the_census() {
        let mut single = dying_group();
        single.members.clear();
        single.leader = task(b'R', PF_EXITING);
        single.leader_threads = 1;
        assert!(
            !final_exit(&mut single),
            "a lone leader still in do_exit is unproven"
        );
        single.leader = task(b'Z', PF_EXITING);
        assert!(final_exit(&mut single), "a lone zombie leader proves");
        let mut exiting = dying_group();
        exiting.leader = task(b'D', PF_EXITING);
        assert!(
            !final_exit(&mut exiting),
            "an exiting, non-zombie leader is unproven"
        );
    }

    /// Real `/proc` reproducer of the non-leader `exec` identity
    /// transfer: the leader leaves by `pthread_exit`, a worker execs,
    /// and the new image (now the leader under the original pid with
    /// the original start time) creates a blocked thread and leaves by
    /// `pthread_exit` too. The held leader task directory follows the
    /// execing thread. The proof runs against the real kernel state
    /// with the live thread hidden from both listings — what a thread
    /// created after the closing listing looks like — and must fail.
    #[test]
    fn real_non_leader_exec_with_a_hidden_live_thread_keeps_the_group_unproven() {
        let step = std::sync::Arc::new(std::sync::Mutex::new("start"));
        let (done, result) = std::sync::mpsc::channel();
        let body_step = std::sync::Arc::clone(&step);
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                exec_transfer_walk(&body_step)
            }));
            let _ = done.send(outcome);
        });
        match result.recv_timeout(Duration::from_secs(60)) {
            Ok(Ok(())) => {}
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(_) => panic!(
                "the exec-transfer walk did not finish within 60 s; stuck at: {}",
                step.lock().unwrap()
            ),
        }
    }

    /// The real OS proof IO with one tid hidden from every listing.
    struct HidingIo<'a> {
        inner: OsExitIo<'a>,
        hidden: u32,
    }
    impl FinalExitIo for HidingIo<'_> {
        type Tasks = std::vec::IntoIter<Result<u32, ()>>;
        type Member = OwnedFd;
        fn group_exited(&mut self) -> Result<bool, ()> {
            FinalExitIo::group_exited(&mut self.inner)
        }
        fn leader(&mut self) -> Result<ExitingTask, ()> {
            FinalExitIo::leader(&mut self.inner)
        }
        fn tasks(&mut self) -> Result<Self::Tasks, ()> {
            let hidden = self.hidden;
            Ok(FinalExitIo::tasks(&mut self.inner)?
                .filter(|tid| *tid != Ok(hidden))
                .collect::<Vec<_>>()
                .into_iter())
        }
        fn open_member(&mut self, tid: u32) -> Result<Option<Self::Member>, ()> {
            FinalExitIo::open_member(&mut self.inner, tid)
        }
        fn member(&mut self, member: &Self::Member) -> Result<ExitingTask, ()> {
            FinalExitIo::member(&mut self.inner, member)
        }
        fn task_tgid(&mut self, member: &Self::Member) -> Result<u32, ()> {
            FinalExitIo::task_tgid(&mut self.inner, member)
        }
    }

    /// Kills and reaps the exec fixture on every exit path.
    struct ExecGroup(Option<std::process::Child>);
    impl Drop for ExecGroup {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn task_tids(pid: u32) -> Vec<u32> {
        let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/task"))
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        tids.sort_unstable();
        tids
    }

    fn exec_transfer_walk(step: &std::sync::Mutex<&'static str>) {
        use std::io::Write as _;
        use std::os::unix::process::CommandExt as _;
        let at = |name: &'static str| *step.lock().unwrap() = name;

        at("build the fixture");
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("mt-exec.c");
        let executable = dir.path().join("mt-exec");
        std::fs::write(&source, MT_EXEC_SOURCE).unwrap();
        let built = std::process::Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap();
        assert!(built.success(), "fixture build failed: {built}");

        at("spawn the fixture");
        let (gate_r, mut gate_w) = std::io::pipe().unwrap();
        let (release_r, mut release_w) = std::io::pipe().unwrap();
        let (gate_raw, release_raw) = (gate_r.as_raw_fd(), release_r.as_raw_fd());
        let mut command = std::process::Command::new(&executable);
        command
            .args(["before", &gate_raw.to_string(), &release_raw.to_string()])
            .stdout(std::process::Stdio::piped());
        // SAFETY: only async-signal-safe prctl/fcntl before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0
                    || libc::fcntl(gate_raw, libc::F_SETFD, 0) != 0
                    || libc::fcntl(release_raw, libc::F_SETFD, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop((gate_r, release_r));
        let pid = child.id();
        let mut stdout = child.stdout.take().unwrap();
        let mut group = ExecGroup(Some(child));
        let pin = PidPin::open(pid).unwrap();
        assert!(pin.pidfd().is_ok(), "the proof needs a pidfd pin");
        let birth = pin.start_time().expect("the pin retains the birth");

        let wait_for = |what: &'static str, done: &dyn Fn() -> bool| {
            at(what);
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < deadline, "timed out: {what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        wait_for("zombie leader with the gated worker", &|| {
            crate::process::process_is_zombie(pid) && task_tids(pid).len() == 2
        });
        let before = task_tids(pid);
        let worker = *before.iter().find(|tid| **tid != pid).unwrap();
        // Hold the leader's task directory across the exec.
        let held = open_task_dir(pin.open_proc_dir().unwrap().directory.as_fd(), pid)
            .unwrap()
            .expect("the zombie leader's task directory opens");
        let read_held = || {
            parse_exiting_task(&read_relative_io(held.as_fd(), c"stat", STAT_LIMIT).unwrap())
                .unwrap()
        };
        let old = read_held();
        assert_eq!(old.stat.state, b'Z');
        assert_eq!(old.stat.birth, birth);
        assert!(
            !pin.final_exit_in_progress(&mut LeaderExitReadBudget::for_test(512)),
            "a live worker keeps the zombie-leader group live"
        );

        at("non-leader exec");
        gate_w.write_all(&[1]).unwrap();
        let mut ready = [0u8; 1];
        stdout.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R", "the new image is up");
        wait_for("exec'd leader leaves, its thread lives", &|| {
            let tids = task_tids(pid);
            crate::process::process_is_zombie(pid) && tids.len() == 2 && !tids.contains(&worker)
        });
        let after = task_tids(pid);
        let live = *after.iter().find(|tid| **tid != pid).unwrap();

        at("held leader follows the execing thread");
        let new = read_held();
        assert_eq!(
            new.stat.state, b'Z',
            "the exec'd leader left by pthread_exit"
        );
        assert_eq!(
            new.stat.birth, birth,
            "de_thread copies the leader's start time"
        );
        assert_eq!(new.threads, Some(2), "the count sees the live thread");
        assert_eq!(pin.original_exited(), Ok(false), "the group lives");

        at("proof with the live thread hidden");
        let mut hiding = HidingIo {
            inner: OsExitIo {
                original: &pin,
                directory: pin.open_proc_dir().unwrap(),
            },
            hidden: live,
        };
        assert!(
            !final_exit_with(
                &mut hiding,
                pid,
                birth,
                &mut LeaderExitReadBudget::for_test(512)
            ),
            "an unlisted live thread after a non-leader exec keeps the group unproven"
        );
        assert!(
            !pin.final_exit_in_progress(&mut LeaderExitReadBudget::for_test(512)),
            "the listed live thread keeps the group live"
        );

        at("release the live thread");
        release_w.write_all(&[1]).unwrap();
        let mut child = group.0.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the group never ended");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(status.success(), "{status}");
        assert_eq!(pin.original_exited(), Ok(true));
    }

    /// `before GATE RELEASE`: the leader leaves by `pthread_exit` while a
    /// worker waits on GATE, then execs this binary as `after`. `after`:
    /// now the leader, it starts a thread blocked on RELEASE (which then
    /// ends the group with status 0), reports `R` and leaves by
    /// `pthread_exit`.
    const MT_EXEC_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *gate_arg;
static char *release_arg;

static void *execer(void *arg) {
    (void)arg;
    char byte;
    if (read(atoi(gate_arg), &byte, 1) != 1) _exit(20);
    char *const argv[] = {"mt-exec", "after", gate_arg, release_arg, NULL};
    /* /proc/self/exe follows the zombie leader, which has no mm. */
    execv("/proc/thread-self/exe", argv);
    _exit(21);
}

static void *blocker(void *arg) {
    (void)arg;
    char byte;
    if (read(atoi(release_arg), &byte, 1) != 1) _exit(22);
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    gate_arg = argv[2];
    release_arg = argv[3];
    pthread_t thread;
    if (strcmp(argv[1], "before") == 0) {
        if (pthread_create(&thread, NULL, execer, NULL)) return 3;
    } else {
        if (pthread_create(&thread, NULL, blocker, NULL)) return 4;
        if (write(STDOUT_FILENO, "R", 1) != 1) return 5;
    }
    pthread_exit(NULL);
}
"#;

    #[test]
    fn real_live_group_is_not_in_final_exit_until_it_exits() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pin = PidPin::open(child.id()).unwrap();
        assert!(pin.pidfd().is_ok(), "the proof needs a pidfd pin");
        assert!(!pin.final_exit_in_progress(&mut LeaderExitReadBudget::for_test(512)));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(pin.final_exit_in_progress(&mut LeaderExitReadBudget::for_test(512)));
    }

    /// The real `/proc` walk arm of the final-exit proof, against a real
    /// multi-threaded child traced so each thread can be held at its exit
    /// stop. The leader leaves through `pthread_exit` (a zombie while its
    /// workers live); the walk proves the group ending only once the last
    /// worker is past user mode (here an unreaped traced zombie), before
    /// the pidfd turns ready.
    ///
    /// Every wait is bounded, and the body runs on its own thread under a
    /// hard deadline, so a stuck step fails with its name instead of
    /// hanging the run.
    #[test]
    fn real_proc_walk_proves_final_exit_only_once_every_thread_is_past_user_mode() {
        let step = std::sync::Arc::new(std::sync::Mutex::new("start"));
        let (done, result) = std::sync::mpsc::channel();
        let body_step = std::sync::Arc::clone(&step);
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                traced_exit_walk(&body_step)
            }));
            let _ = done.send(outcome);
        });
        match result.recv_timeout(Duration::from_secs(60)) {
            Ok(Ok(())) => {}
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(_) => panic!(
                "the traced exit walk did not finish within 60 s; stuck at: {}",
                step.lock().unwrap()
            ),
        }
    }

    /// Bounded `waitpid(tid, __WALL)`: polls with `WNOHANG` until `tid`
    /// reports or `within` passes.
    fn wait_tid_within(tid: libc::pid_t, within: Duration, what: &str) -> libc::c_int {
        let deadline = Instant::now() + within;
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: a writable status word; `tid` is our traced task.
            let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if rc == tid {
                return status;
            }
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("waitpid({tid}) for {what} failed: {error}");
            }
            assert!(
                Instant::now() < deadline,
                "no wait status from {tid} for {what} within {within:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[cfg(any(target_env = "gnu", target_env = "uclibc"))]
    type PtraceRequest = libc::c_uint;
    #[cfg(not(any(target_env = "gnu", target_env = "uclibc")))]
    type PtraceRequest = libc::c_int;

    fn ptrace_op(request: PtraceRequest, tid: libc::pid_t, data: usize) {
        // SAFETY: `tid` is stopped under our ptrace; `data` is valid for
        // the request (a flag word or a writable `c_ulong`).
        let rc = unsafe { libc::ptrace(request, tid, 0usize, data) };
        assert!(
            rc >= 0,
            "ptrace({request}, {tid}) failed: {}",
            io::Error::last_os_error()
        );
    }

    fn wait_exit_event(tid: libc::pid_t, event: libc::c_int, what: &str) {
        let status = wait_tid_within(tid, Duration::from_secs(10), what);
        assert!(
            libc::WIFSTOPPED(status)
                && libc::WSTOPSIG(status) == libc::SIGTRAP
                && (status >> 16) & 0xffff == event,
            "{what}: unexpected wait status {status:#x} from {tid}"
        );
    }
