    use p11scope_ebpf_common::{
        COALESCED_NO_HELPER_RC, DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LOADER, DiscoveryRecord,
        PAUSE_ARMED, PAUSE_REQUESTED,
    };
    use std::collections::{BTreeMap, VecDeque};

    struct FakeIo {
        now: VecDeque<Result<u64, String>>,
        fallback_now: u64,
        states: VecDeque<Result<BTreeMap<u32, u8>, String>>,
        /// Last staged task set, repeated once the queue drains: like the
        /// real `/proc` read, the fake's world persists until scripted
        /// otherwise. `None` until the first staged read.
        stable_states: Option<BTreeMap<u32, u8>>,
        starts: VecDeque<Result<BTreeMap<u32, u64>, String>>,
        last_states: BTreeMap<u32, u8>,
        /// Scripted last-attach instants, one per read; the last one
        /// repeats. Default: none recorded.
        attach_instants: VecDeque<Option<u64>>,
        fallback_attach: Option<u64>,
        /// Scripted boot-clock readings, one per read; then `fallback_boot`.
        /// Default: unreadable.
        boot_clock: VecDeque<Option<u64>>,
        fallback_boot: Option<u64>,
        state_reads: u64,
        queue: VecDeque<Result<Option<DiscoveryItem>, String>>,
        authorization: Option<u64>,
        authorization_results: VecDeque<Result<Option<u64>, String>>,
        /// What the map holds after an arm.
        arm_leaves: Option<u64>,
        marker: bool,
        events: Vec<&'static str>,
        applied: Vec<DiscoveryRecord>,
        apply_deadlines: Vec<Option<u64>>,
        fail_detach: bool,
        fail_remove: bool,
        fail_read: bool,
        fail_resume: bool,
        fail_apply: bool,
        apply_outcome_diagnostic: Option<PauseDiagnostic>,
        apply_error_diagnostic: Option<PauseDiagnostic>,
        fail_terminal_apply: bool,
        unvalidated_records: u64,
        required_complete: bool,
        fail_wait: bool,
        /// Waits that succeed before every later wait fails. Default: no limit.
        fail_wait_after: Option<usize>,
        waits_done: usize,
        /// Fails the first stop-clock read after the first boot-clock read
        /// (the resume hold's), once.
        fail_first_now_after_boot: bool,
        boot_read: bool,
        cancelled: bool,
        /// Cancelled from this many questions on.
        cancelled_after: Option<usize>,
        same_generation: bool,
        same_generation_results: VecDeque<Result<bool, String>>,
        original_exited: bool,
        fail_original_exited: bool,
        resume_authorization: Option<Option<u64>>,
        resumed: bool,
        removal_hides_win: bool,
        hidden_wins_removed: u64,
        /// A removed win's hook has not sent its stop yet; it does so before
        /// `wait_hooks_out` returns, so an earlier resume is lost on it.
        stop_on_its_way: bool,
        child_stopped: bool,
        /// The capture stopped its hooks, as `Owned::finish` does first.
        hooks_quiet: bool,
        /// No grace period can be proven on this host.
        hooks_unproven: bool,
        stop_doubts: Vec<StopDoubt>,
        post_resume_all_stopped: bool,
        post_resume_now: VecDeque<Result<u64, String>>,
        ring_losses: VecDeque<Result<u64, String>>,
        fallback_ring_loss: u64,
        revalidation_required_complete: bool,
        revalidation_consumes_winner: bool,
        revalidation_item: Option<DiscoveryItem>,
        revalidation_deferred: Option<TimedItem>,
        revalidation_error: Option<String>,
        retirement_stop_candidate_seen: bool,
        revalidation_pause_owned: Vec<bool>,
        apply_pause_owned: Vec<bool>,
        terminal_batches: Vec<TerminalBatch>,
        handed_back: Vec<TerminalBatch>,
        keeps_failed_batch: bool,
        refuses_hand_back: bool,
        reconcile_results: VecDeque<Result<(), String>>,
        terminal_cleanup_results: VecDeque<Result<(), String>>,
        terminal_authority_pending: bool,
        publication_pending: bool,
        providers_known: usize,
        unpaused_publications: u64,
        arm_failed_notes: u64,
        unconfirmed_notes: u64,
        release_unproven_notes: u64,
    }

    impl Default for FakeIo {
        fn default() -> Self {
            Self {
                now: VecDeque::new(),
                fallback_now: 0,
                states: VecDeque::new(),
                stable_states: None,
                starts: VecDeque::new(),
                last_states: BTreeMap::new(),
                attach_instants: VecDeque::new(),
                fallback_attach: None,
                boot_clock: VecDeque::new(),
                fallback_boot: None,
                state_reads: 0,
                queue: VecDeque::new(),
                authorization: None,
                authorization_results: VecDeque::new(),
                arm_leaves: Some(PAUSE_ARMED),
                marker: false,
                events: Vec::new(),
                applied: Vec::new(),
                apply_deadlines: Vec::new(),
                fail_detach: false,
                fail_remove: false,
                fail_read: false,
                fail_resume: false,
                fail_apply: false,
                apply_outcome_diagnostic: None,
                apply_error_diagnostic: None,
                fail_terminal_apply: false,
                unvalidated_records: 0,
                required_complete: true,
                fail_wait: false,
                fail_wait_after: None,
                waits_done: 0,
                fail_first_now_after_boot: false,
                boot_read: false,
                cancelled: false,
                cancelled_after: None,
                same_generation: true,
                same_generation_results: VecDeque::new(),
                original_exited: false,
                fail_original_exited: false,
                resume_authorization: None,
                resumed: false,
                removal_hides_win: false,
                hidden_wins_removed: 0,
                stop_on_its_way: false,
                child_stopped: false,
                hooks_quiet: false,
                hooks_unproven: false,
                stop_doubts: Vec::new(),
                post_resume_all_stopped: false,
                post_resume_now: VecDeque::new(),
                ring_losses: VecDeque::new(),
                fallback_ring_loss: 0,
                revalidation_required_complete: true,
                revalidation_consumes_winner: false,
                revalidation_item: None,
                revalidation_deferred: None,
                revalidation_error: None,
                retirement_stop_candidate_seen: false,
                revalidation_pause_owned: Vec::new(),
                apply_pause_owned: Vec::new(),
                terminal_batches: Vec::new(),
                handed_back: Vec::new(),
                keeps_failed_batch: false,
                refuses_hand_back: false,
                reconcile_results: VecDeque::new(),
                terminal_cleanup_results: VecDeque::new(),
                terminal_authority_pending: false,
                publication_pending: false,
                providers_known: 0,
                unpaused_publications: 0,
                arm_failed_notes: 0,
                unconfirmed_notes: 0,
                release_unproven_notes: 0,
            }
        }
    }

    impl PauseIo for FakeIo {
        fn now_ns(&mut self) -> Result<u64, String> {
            if self.fail_first_now_after_boot && self.boot_read {
                self.fail_first_now_after_boot = false;
                return Err("clock".into());
            }
            if self.resumed
                && let Some(now) = self.post_resume_now.pop_front()
            {
                if let Ok(now) = now {
                    self.fallback_now = now;
                }
                return now;
            }
            match self.now.pop_front() {
                Some(Ok(now)) => {
                    self.fallback_now = now;
                    Ok(now)
                }
                Some(Err(error)) => Err(error),
                None => {
                    self.fallback_now = self.fallback_now.saturating_add(1);
                    Ok(self.fallback_now)
                }
            }
        }

        fn wait_one_ms(&mut self) -> Result<(), String> {
            self.events.push("wait");
            if self.fail_wait || self.fail_wait_after.is_some_and(|n| self.waits_done >= n) {
                return Err("wait".into());
            }
            self.waits_done += 1;
            self.fallback_now = self.fallback_now.saturating_add(SAMPLE_NS);
            Ok(())
        }

        fn task_states(&mut self, _: u32) -> Result<BTreeMap<u32, u8>, String> {
            self.state_reads = self.state_reads.saturating_add(1);
            let states = match self.states.pop_front() {
                Some(states) => {
                    if let Ok(states) = &states {
                        self.stable_states = Some(states.clone());
                    }
                    states
                }
                None if self.resumed && !self.post_resume_all_stopped => {
                    Ok([(41, b'R'), (42, b'T')].into_iter().collect())
                }
                None => Ok(self.stable_states.clone().unwrap_or_else(stopped)),
            };
            if let Ok(states) = &states {
                self.last_states = states.clone();
            }
            states
        }

        fn task_samples(&mut self, pid: u32) -> Result<BTreeMap<u32, TaskSample>, String> {
            let states = self.task_states(pid)?;
            let starts = self.scripted_starts()?;
            Ok(states
                .into_iter()
                .map(|(tid, state)| {
                    let start = starts.get(&tid).copied();
                    (tid, TaskSample { state, start })
                })
                .collect())
        }

        fn last_hook_attach_boot_ns(&mut self) -> Option<u64> {
            if let Some(instant) = self.attach_instants.pop_front() {
                self.fallback_attach = instant;
            }
            self.fallback_attach
        }

        fn boot_now_ns(&mut self) -> Option<u64> {
            self.boot_read = true;
            self.boot_clock.pop_front().unwrap_or(self.fallback_boot)
        }

        fn dequeue(&mut self) -> Result<Option<DiscoveryItem>, String> {
            self.events.push("dequeue");
            let item = self.queue.pop_front().unwrap_or(Ok(None));
            if matches!(item, Ok(Some(DiscoveryItem::Record(_)))) {
                self.resumed = false;
            }
            item
        }

        fn arm(&mut self, cell: &mut HeldCell, _: &PauseAuthority) -> Result<ArmOutcome, String> {
            self.events.push("arm");
            self.authorization = self.arm_leaves;
            // The cell reads back what it wrote.
            Ok(ArmOutcome::of(self.authorization(cell)))
        }

        fn authorization(&mut self, _: &HeldCell) -> Result<Authorization, String> {
            self.events.push("read");
            let value = if let Some(result) = self.authorization_results.pop_front() {
                result
            } else if self.fail_read {
                Err("read".into())
            } else {
                Ok(self.authorization)
            };
            value.map(Authorization::of_scripted)
        }

        fn disarm(
            &mut self,
            _: &mut HeldCell,
            _: &PauseAuthority,
            quiet: Option<HooksQuiet>,
        ) -> Result<Disarmed, String> {
            self.events.push("remove");
            if self.fail_remove {
                return Err("remove".into());
            }
            let removed = self.authorization.take();
            if self.removal_hides_win && removed == Some(PAUSE_ARMED) {
                // Models a hook winning between the map lookup and the
                // delete: userspace observed ARMED but deleted a won
                // REQUESTED, so the child is stopped with no recorded win.
                self.hidden_wins_removed = self.hidden_wins_removed.saturating_add(1);
                self.stop_on_its_way = true;
            }
            Ok(Disarmed::of(
                Authorization::of_scripted(removed),
                quiet.as_ref(),
            ))
        }

        fn hooks_quiet(&mut self) -> Option<HooksQuiet> {
            self.hooks_quiet.then(HooksQuiet::for_test)
        }

        fn wait_hooks_out(&mut self, _: &mut HeldCell) -> bool {
            if self.hooks_unproven {
                return false;
            }
            if std::mem::take(&mut self.stop_on_its_way) {
                self.child_stopped = true;
            }
            true
        }

        fn stop_landed(&mut self, _: u32) -> Result<bool, String> {
            Ok(self.child_stopped)
        }

        fn apply_batch(
            &mut self,
            records: Vec<DiscoveryRecord>,
            deadline: Option<u64>,
            additions_allowed: bool,
            pause_owned: bool,
            terminal_batch: &mut Option<TerminalBatch>,
        ) -> Result<PauseBatchOutcome, PauseBatchError> {
            self.events.push(if additions_allowed {
                "apply"
            } else {
                "account"
            });
            if self.fail_apply && additions_allowed {
                return Err(PauseBatchError::new("apply", self.apply_error_diagnostic));
            }
            if self.fail_terminal_apply && !additions_allowed {
                return Err(PauseBatchError::new(
                    "terminal apply",
                    self.apply_error_diagnostic,
                ));
            }
            self.apply_deadlines.push(deadline);
            self.apply_pause_owned.push(pause_owned);
            if let Some(batch) = terminal_batch.take() {
                self.terminal_batches.push(batch);
            }
            self.applied.extend(records);
            Ok(PauseBatchOutcome {
                required_complete: self.required_complete,
                diagnostic: self.apply_outcome_diagnostic,
            })
        }

        fn account_unvalidated_records(&mut self, count: u64) {
            self.events.push("unvalidated");
            self.unvalidated_records = self.unvalidated_records.saturating_add(count);
        }

        fn reconcile_terminal_authority(
            &mut self,
            _: &mut Option<TerminalBatch>,
        ) -> Result<(), String> {
            self.reconcile_results.pop_front().unwrap_or(Ok(()))
        }

        fn cleanup_terminal_batch_without_replay(
            &mut self,
            terminal_batch: &mut Option<TerminalBatch>,
        ) -> Result<(), String> {
            self.events.push("discard");
            let result = self.terminal_cleanup_results.pop_front().unwrap_or(Ok(()));
            if result.is_ok() {
                self.terminal_authority_pending = false;
            }
            // The engine refuses before it takes the batch.
            if result.is_ok() || !self.keeps_failed_batch {
                terminal_batch.take();
            }
            result
        }

        fn look_after_arms(
            &mut self,
            _: &mut Option<TerminalBatch>,
        ) -> Result<(), PauseBatchError> {
            self.events.push("look");
            Ok(())
        }

        fn hand_back_terminal_batch(
            &mut self,
            terminal_batch: &mut Option<TerminalBatch>,
        ) -> Result<(), String> {
            if self.refuses_hand_back && terminal_batch.is_some() {
                return Err("refused".into());
            }
            self.handed_back.extend(terminal_batch.take());
            Ok(())
        }

        fn terminal_authority_pending(&self) -> bool {
            self.terminal_authority_pending
        }

        fn revalidate_after_release(
            &mut self,
            pause_owned: bool,
        ) -> Result<PauseRevalidationOutcome, String> {
            self.events.push("revalidate");
            self.revalidation_pause_owned.push(pause_owned);
            if let Some(error) = self.revalidation_error.take() {
                return Err(error);
            }
            if let Some(deferred) = self.revalidation_deferred.take() {
                return Ok(PauseRevalidationOutcome::Deferred(deferred));
            }
            if let Some(item) = self.revalidation_item.take() {
                if pause_owned {
                    self.authorization = Some(PAUSE_REQUESTED);
                    self.revalidation_consumes_winner = matches!(
                        &item,
                        DiscoveryItem::Record(record) if record.send_signal_rc == 0
                    );
                    return Ok(PauseRevalidationOutcome::Deferred(TimedItem {
                        before_ns: 1,
                        after_ns: 2,
                        item,
                        terminal_batch: None,
                    }));
                } else if let DiscoveryItem::Record(record) = item {
                    self.applied.push(record);
                }
            }
            Ok(PauseRevalidationOutcome::Complete(PauseBatchOutcome {
                required_complete: self.revalidation_required_complete,
                diagnostic: None,
            }))
        }

        fn marker_seen(&mut self) -> Result<bool, String> {
            Ok(self.marker)
        }

        fn resume(&mut self, _: &PauseAuthority) -> Result<(), String> {
            self.events.push("resume");
            if self.fail_resume {
                Err("resume".into())
            } else {
                self.resumed = true;
                self.child_stopped = false;
                if let Some(authorization) = self.resume_authorization {
                    self.authorization = authorization;
                }
                Ok(())
            }
        }

        fn detach_pause_links(&mut self) -> Result<(), String> {
            self.events.push("detach");
            if self.fail_detach {
                Err("detach".into())
            } else {
                Ok(())
            }
        }

        fn same_generation(&mut self, _: u32, _: u64) -> Result<bool, String> {
            self.same_generation_results
                .pop_front()
                .unwrap_or(Ok(self.same_generation))
        }

        fn original_exited(&mut self) -> Result<bool, String> {
            if self.fail_original_exited {
                return Err("exited".into());
            }
            Ok(self.original_exited)
        }

        fn ring_loss(&mut self) -> Result<u64, String> {
            match self.ring_losses.pop_front() {
                Some(Ok(loss)) => {
                    self.fallback_ring_loss = loss;
                    Ok(loss)
                }
                Some(Err(error)) => Err(error),
                None => Ok(self.fallback_ring_loss),
            }
        }

        fn cancelled(&mut self) -> Result<bool, String> {
            if let Some(left) = &mut self.cancelled_after {
                self.cancelled = *left == 0;
                *left = left.saturating_sub(1);
            }
            Ok(self.cancelled)
        }

        fn take_stop_candidate_seen(&mut self) -> bool {
            let seen = self.revalidation_consumes_winner || self.retirement_stop_candidate_seen;
            self.revalidation_consumes_winner = false;
            self.retirement_stop_candidate_seen = false;
            seen
        }

        fn providers_known(&mut self) -> usize {
            self.providers_known
        }

        fn publication_pending(&mut self) -> bool {
            self.publication_pending
        }

        fn note_unpaused_publication(&mut self) {
            self.unpaused_publications += 1;
        }

        fn note_unconfirmed_cycle(&mut self) {
            self.unconfirmed_notes += 1;
        }

        fn note_stop_doubt(&mut self, why: StopDoubt) {
            self.stop_doubts.push(why);
        }

        fn note_arm_failed(&mut self) {
            self.arm_failed_notes += 1;
        }

        fn note_release_unproven(&mut self) {
            self.release_unproven_notes += 1;
        }
    }

    fn stopped() -> BTreeMap<u32, u8> {
        [(41, b'T'), (42, b'T')].into_iter().collect()
    }

    #[test]
    fn task_state_parser_uses_the_final_comm_field_delimiter() {
        assert_eq!(
            parse_task_state(b"41 (name with ) inside) T 1 2 3\n"),
            Some(b'T')
        );
        assert_eq!(parse_task_state(b"missing delimiter"), None);
        let mut child = std::process::Command::new("sleep")
            .arg("1")
            .die_with_parent()
            .spawn()
            .unwrap();
        assert!(!read_task_states(child.id()).unwrap().is_empty());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    fn successful_io(records: Vec<DiscoveryRecord>) -> FakeIo {
        let mut queue: VecDeque<_> = records
            .into_iter()
            .map(|record| Ok(Some(DiscoveryItem::Record(record))))
            .collect();
        queue.push_back(Ok(None));
        queue.push_back(Ok(None));
        FakeIo {
            now: [10, 11].into_iter().map(Ok).collect(),
            states: VecDeque::from([Ok(stopped()), Ok(stopped()), Ok(stopped())]),
            queue,
            authorization: Some(PAUSE_REQUESTED),
            ..FakeIo::default()
        }
    }

    fn collect_owned_retirement_for_test(
        item: DiscoveryItem,
        post_clock: Result<u64, anyhow::Error>,
        same_generation: bool,
    ) -> (Result<(Vec<DiscoveryRecord>, u64), anyhow::Error>, bool) {
        let mut clocks = VecDeque::from([Ok(1), post_clock]);
        let mut item = Some(item);
        let mut stop_candidate_seen = false;
        let result = collect_timed_retirement_with(
            41,
            None,
            &mut stop_candidate_seen,
            true,
            None,
            || clocks.pop_front().expect("one before and one after clock"),
            || Ok(item.take()),
            || Ok(same_generation),
        );
        (result, stop_candidate_seen)
    }

    #[test]
    fn never_has_no_owner_map_signal_or_counter_side_effect() {
        let mut io = FakeIo::default();
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Never, 41, 9, stopped());
        assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Disabled);
        assert!(io.events.is_empty());
        assert_eq!(coordinator.counters(), PauseCounters::default());
        assert_eq!(coordinator.status(), PauseStatus::None);
    }

    /// F-T4-2: the run loop asks `stop_pending` on every tick between frames,
    /// so it performs no I/O unless an epoch is armed, and exactly one
    /// authorization read while one is. `never`, an unarmed pause, and a
    /// retired policy (arm's own gate) all answer without I/O. Only an exact
    /// ARMED readback proves no stop is pending. REQUESTED, an absent or
    /// unknown state, and a failed read send the tick to `service`.
    #[test]
    fn stop_pending_costs_one_authorization_read_and_only_while_armed() {
        for (policy, armed, rearming_enabled) in [
            (PausePolicy::Never, true, true),
            (PausePolicy::Auto, false, true),
            (PausePolicy::Always, false, true),
            (PausePolicy::Auto, true, false),
        ] {
            let mut io = FakeIo {
                authorization: Some(PAUSE_REQUESTED),
                ..FakeIo::default()
            };
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.armed = armed;
            coordinator.rearming_enabled = rearming_enabled;
            assert!(
                !coordinator.stop_pending(&mut io),
                "{policy:?} armed={armed} rearming={rearming_enabled}"
            );
            assert!(io.events.is_empty(), "{policy:?}: {:?}", io.events);
        }

        for (authorization, pending) in [
            (Ok(Some(PAUSE_ARMED)), false),
            (Ok(Some(PAUSE_REQUESTED)), true),
            (Ok(None), true),
            (Ok(Some(999)), true),
            (Err("read".to_string()), true),
        ] {
            for policy in [PausePolicy::Auto, PausePolicy::Always] {
                let mut io = FakeIo {
                    authorization_results: VecDeque::from([authorization.clone()]),
                    ..FakeIo::default()
                };
                let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
                coordinator.arm_for_test();
                assert_eq!(
                    coordinator.stop_pending(&mut io),
                    pending,
                    "{policy:?}: {authorization:?}"
                );
                assert_eq!(io.events, ["read"], "{policy:?}: {authorization:?}");
                assert_eq!(coordinator.counters(), PauseCounters::default());
            }
        }
    }

    #[test]
    fn preflight_binds_the_real_owned_child_pidfd_generation_and_task_set() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let expected = [(child.pid(), b'S')].into_iter().collect();
        let mut io = FakeIo {
            states: VecDeque::from([Ok(expected)]),
            ..FakeIo::default()
        };

        let coordinator = PauseCoordinator::preflight(PausePolicy::Always, &child, &mut io)
            .expect("the retained real pidfd must authorize preflight");

        assert_eq!(coordinator.pid, child.pid());
        assert_eq!(coordinator.generation(), child.generation().get());
        assert_eq!(
            coordinator.expected_tasks,
            [(child.pid(), b'S')].into_iter().collect()
        );
    }

    /// Preflight dates every thread it freezes: a thread whose start time
    /// cannot be read refuses the pause instead of joining the expected set
    /// undated.
    #[test]
    fn preflight_refuses_a_thread_without_a_start_time() {
        let child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        let expected = [(child.pid(), b'S')].into_iter().collect();
        let mut io = FakeIo {
            states: VecDeque::from([Ok(expected)]),
            starts: VecDeque::from([Ok(BTreeMap::new())]),
            ..FakeIo::default()
        };

        let error = PauseCoordinator::preflight(PausePolicy::Always, &child, &mut io)
            .err()
            .expect("an undated preflight thread must refuse");

        assert!(
            error
                .to_string()
                .contains("start time during pause preflight"),
            "{error}"
        );
    }

    /// An `auto` preflight that cannot start degrades instead of failing
    /// the child: one counted partial attempt, arming disabled, no hold,
    /// cleanup a no-op. (`always` still refuses: see the preflight tests.)
    #[test]
    fn degraded_auto_counts_one_partial_and_never_arms() {
        let mut coordinator = PauseCoordinator::degraded_auto(41, 9);
        let mut io = FakeIo::default();

        assert_eq!(coordinator.policy, PausePolicy::Auto);
        assert_eq!(coordinator.pid, 41);
        assert_eq!(coordinator.generation(), 9);
        assert!(!coordinator.is_armed());
        assert!(!coordinator.rearming_enabled());
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 1,
                confirmed: 0,
                partial: 1,
                unavailable: 0,
            }
        );
        assert!(coordinator.counters().valid());
        assert_eq!(coordinator.status(), PauseStatus::Partial);
        assert!(coordinator.pause_hold().is_none());

        assert_eq!(
            coordinator
                .arm(&mut io)
                .expect("a disabled arm cannot fail"),
            ArmResult::Disabled
        );
        assert!(!coordinator.stop_pending(&mut io));
        coordinator.cleanup(&mut io).expect("nothing to clean");
        assert_eq!(coordinator.counters().partial, 1);
    }

    /// The owned child ends; its last records are already in the ring. Nothing
    /// else can be producing under that pid — the unreaped fork child still
    /// holds it — so the records are still this generation's and the ordinary
    /// end is not a lost generation. Reaping is what releases the pid, and only
    /// then must nothing be attributed to it.
    #[test]
    fn the_owned_generation_survives_its_child_ordinary_exit_until_it_is_reaped() {
        let mut child = OwnedChild::spawn("/bin/true".into(), Vec::new()).unwrap();
        child.release().unwrap();
        assert!(
            child
                .pin()
                .wait_ready(Some(Duration::from_secs(5)))
                .unwrap(),
            "the owned child must reach its ordinary end"
        );
        assert!(!child.still_running());

        assert!(
            owned_generation_retained(&child).unwrap(),
            "an unreaped exit still holds the pid: the ring's records are still this generation's"
        );

        child.wait_for(Some(Duration::ZERO), false).unwrap();
        assert!(
            !owned_generation_retained(&child).unwrap(),
            "a reaped pid can be reused, so nothing may still be attributed to it"
        );
    }

    #[test]
    fn accepted_zero_requires_requested_epoch_and_is_marked_before_post_dequeue_clock() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();
        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters().attempts, 1);
        assert_eq!(coordinator.counters().confirmed, 1);
        assert_eq!(coordinator.status(), PauseStatus::Sigstop);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
        assert_eq!(io.applied.len(), 1);

        let mut ordinary = successful_io(vec![record(10, 0, false)]);
        ordinary.authorization = None;
        let mut no_epoch = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        no_epoch.service(&mut ordinary).unwrap();
        assert_eq!(no_epoch.counters(), PauseCounters::default());
        assert!(!ordinary.events.contains(&"resume"));
    }

    #[test]
    fn final_resume_all_stopped_to_deadline_is_lifecycle_fatal_not_partial() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.post_resume_all_stopped = true;
        io.resume_authorization = Some(None);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.successors_left = 0;
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 1,
                confirmed: 0,
                partial: 0,
                unavailable: 0,
            }
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    #[test]
    fn successor_requested_after_resume_confirms_even_while_tasks_remain_stopped() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(Some(PAUSE_REQUESTED));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            1
        );
    }

    /// Successor-subcase twin: the first cycle confirms with its successor
    /// arm still live, then a failure cleanup removes that ARMED successor
    /// while the child runs. A hook may have won inside that removal just
    /// like any other, so the cleanup protectively resumes; the first
    /// cycle's normal resume plus the doubt resume make two.
    #[test]
    fn successor_arm_removal_hiding_a_won_stop_is_protectively_resumed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(Some(PAUSE_ARMED));
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();
        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));

        io.ring_losses = VecDeque::from([Ok(1)]);
        io.queue.push_back(Ok(None));
        io.removal_hides_win = true;

        coordinator.service(&mut io).unwrap();

        assert_eq!(io.hidden_wins_removed, 1);
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 2,
                confirmed: 1,
                partial: 1,
                unavailable: 0,
            }
        );
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2
        );
    }

    #[test]
    fn successor_requested_after_resume_deadline_is_protectively_resumed() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(Some(PAUSE_REQUESTED));
        io.post_resume_now = VecDeque::from([Ok(CYCLE_NS + 11)]);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.arm_for_test();

        let error = coordinator.service(&mut io).unwrap_err();

        assert!(error.lifecycle());
        assert_eq!(coordinator.counters().confirmed, 0);
        assert_eq!(
            io.events.iter().filter(|event| **event == "resume").count(),
            2
        );
    }

    #[test]
    fn final_resume_with_a_running_task_and_no_authorization_confirms() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.resume_authorization = Some(None);
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.successors_left = 0;
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

    /// The final cycle resumed the child, but the key is not gone: under
    /// `auto` the cycle is partial, a required pause ends the capture.
    #[test]
    fn a_final_resume_with_the_key_still_there_is_not_confirmed() {
        for (authorization, resumed) in [(Some(PAUSE_REQUESTED), 1), (Some(999), 2)] {
            for policy in [PausePolicy::Auto, PausePolicy::Always] {
                let case = format!("{authorization:?}/{policy:?}");
                let mut io = successful_io(vec![record(10, 0, false)]);
                io.resume_authorization = Some(authorization);
                let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
                coordinator.successors_left = 0;
                coordinator.arm_for_test();

                let result = coordinator.service(&mut io);

                assert_eq!(coordinator.counters().confirmed, 0, "{case}");
                assert_eq!(resumes(&io), resumed, "{case}");
                if policy == PausePolicy::Auto {
                    result.unwrap();
                    assert_eq!(coordinator.counters(), PauseCounters::partial(1), "{case}");
                } else {
                    assert!(result.unwrap_err().lifecycle(), "{case}");
                }
            }
        }
    }

    #[test]
    fn original_generation_exit_confirms_after_resume() {
        let mut io = successful_io(vec![record(10, 0, false)]);
        io.post_resume_all_stopped = true;
        io.resume_authorization = Some(None);
        io.original_exited = true;
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Auto, 41, 9, stopped());
        coordinator.successors_left = 0;
        coordinator.arm_for_test();

        coordinator.service(&mut io).unwrap();

        assert_eq!(coordinator.counters(), PauseCounters::confirmed(1));
    }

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
