
/// DR-LEAKED-STOPPED-HOLD regression: a test binary that dies without
/// unwinding runs no `Drop`. Model that by forgetting the owned children
/// of a test thread that then ends: both a stopped released command and
/// a stopped pre-exec child (whose release pipe stays open, so EOF cannot
/// end it) must still die by the test-only parent-death SIGKILL.
#[test]
fn stopped_children_die_with_the_test_thread_that_forked_them() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap().to_owned();
    let pids = std::thread::spawn(move || {
        let mut released = spawn(&sleeper, &[]);
        released.release().unwrap();
        let unreleased = spawn("/bin/sh", &["-c", "exit 0"]);
        wait_for_session_leader(&unreleased);
        for child in [&released, &unreleased] {
            child.pin().send_signal(libc::SIGSTOP).unwrap();
            wait_until(
                || child_is_stopped(child.pid()),
                "the owned child never entered the stopped state",
            );
        }
        let pids = [released.pid(), unreleased.pid()];
        // As if the test binary were killed here: no Drop, no reap, and
        // the pre-exec child's release pipe stays open.
        std::mem::forget(released);
        std::mem::forget(unreleased);
        pids
    })
    .join()
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut outcomes = Vec::new();
    for pid in pids {
        let mut status = 0;
        loop {
            // SAFETY: the pid is this process's own unreaped child.
            let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if waited == pid as libc::pid_t {
                outcomes.push(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL);
                break;
            }
            if Instant::now() >= deadline {
                for pid in pids {
                    // SAFETY: SIGKILL to this process's own unreaped child.
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                    // SAFETY: as above; reaps the child just killed.
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
                }
                panic!("a stopped child outlived the test thread that forked it: {pids:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(outcomes, [true, true], "both children must die by SIGKILL");
}

fn child_is_stopped(pid: u32) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.split(' ').nth(2).is_some_and(|state| state == "T")
}

#[test]
fn signal_settlement_resumes_a_stopped_child_before_forwarding_sigterm() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    // The pause path holds the owned child in T (SIGSTOP) while the
    // observer is signalled; settle must resume it first, because a
    // stopped child cannot observe the forwarded SIGTERM and would
    // otherwise burn both grace windows before SIGKILL.
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );

    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(300)).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

/// F-25's other shape: the child held in T also refuses to exit on
/// SIGTERM. Settlement must resume it first, so the forwarded SIGTERM is
/// actually delivered (its handler runs) instead of pending behind the
/// stop, and then escalate to SIGKILL on its fixed budget: two grace
/// windows plus the final kill grace, never a wait on the child itself.
#[test]
fn operator_stop_delivers_sigterm_to_a_held_child_then_escalates_within_the_bound() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("ready");
    let term_seen = directory.path().join("term-seen");
    // The paths travel as positional parameters, never as script text.
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            "exec 2>/dev/null; trap ': > \"$2\"' TERM; : > \"$1\"; while :; do sleep 1; done",
            "sh",
            ready.to_str().unwrap(),
            term_seen.to_str().unwrap(),
        ],
    );
    child.release().unwrap();
    wait_until(
        || ready.exists(),
        "the TERM fixture never installed its handler",
    );
    let rescue_pidfd = duplicate_fd(child.pin().pidfd().unwrap());
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(rescue_pidfd.as_fd()),
        "the fixture child never entered the stopped state",
    );

    let signals = Arc::new(SignalState::new());
    signals.observe(libc::SIGTERM);
    let grace = Duration::from_secs(1);
    let bound = grace.saturating_mul(2).saturating_add(FINAL_KILL_GRACE);
    let settling = Arc::clone(&signals);
    let (settled_tx, settled_rx) = std::sync::mpsc::channel();
    let started = Instant::now();
    let settle = std::thread::spawn(move || {
        let outcome = settle_after_signal_with_grace(&mut child, &settling, grace)
            .map_err(|error| format!("{error:#}"));
        settled_tx.send((outcome, child.is_reaped())).unwrap();
    });
    let settled = settled_rx.recv_timeout(bound);
    let elapsed = started.elapsed();
    if settled.is_err() {
        // Unwedge the harness before failing: kill the exact child.
        let _ = rescue_original_pidfd(
            rescue_pidfd.as_raw_fd(),
            &std::sync::atomic::AtomicBool::new(false),
        );
    }
    settle.join().unwrap();
    let (outcome, reaped) = settled.unwrap_or_else(|_| {
        panic!("settling a held child that survives SIGTERM overran its {bound:?} budget")
    });

    assert_eq!(outcome, Ok(ChildOutcome::Exited(128 + libc::SIGKILL)));
    assert!(reaped);
    assert!(
        term_seen.exists(),
        "the forwarded SIGTERM never reached the held child: it was not resumed first"
    );
    assert!(elapsed < bound, "settlement took {elapsed:?}");
}

/// The scripted half of a pause-held owned child: the authorization map,
/// the discovery queue, the coordinator's monotonic clock, and a count of
/// resumes. The clock advances by one tick per read, so no coordinator
/// deadline (the 500 ms cleanup bound included) depends on scheduling.
/// Everything else the shutdown test below drives is real — the
/// coordinator, the owned child, its pidfd SIGCONT, its `/proc` task
/// states, and the settlement path.
///
/// The F-T4-2 tick tests add several scripted pieces, so they can confirm
/// a full cycle, observe what a tick hands the capture loop, and price an
/// idle tick:
/// - a batch outcome (`required_complete`);
/// - whether a batch with records changes the attach plan
///   (`batch_changes_plan`, reported through `plan_changed` per tick);
/// - a successor stop on the first resume;
/// - counts of the scripted I/O.
///
/// All of these default to the shutdown test's behaviour.
#[derive(Default)]
struct HeldPause {
    authorization: Option<u64>,
    queue: std::collections::VecDeque<crate::discovery::pause::DiscoveryItem>,
    now_ns: u64,
    resumes: usize,
    required_complete: bool,
    batch_changes_plan: bool,
    plan_changed: bool,
    successor_on_resume: bool,
    hooks: Vec<u64>,
    resumed_at: Vec<u64>,
    authorization_reads: usize,
    dequeues: usize,
    arm_error: Option<String>,
    /// Post-release revalidation hands the queued record back as a
    /// deferred pause-owned item (the first hold right after release).
    deferred_revalidation: bool,
    /// The capture stopped its hooks, as `Owned::finish` does before the
    /// cleanup.
    hooks_stopped: bool,
}

/// The helper's stop, as the kernel performs it: a loader hook in the
/// owned child consumes the ARMED authorization (REQUESTED), queues its
/// record stamped on the coordinator's clock (never older than the arm it
/// consumed), and its SIGSTOP holds the child. Returns the hook timestamp
/// that starts the stop's causal deadline.
fn helper_stop(child: &OwnedChild, held: &mut HeldPause) -> u64 {
    held.authorization = Some(p11scope_ebpf_common::PAUSE_REQUESTED);
    // SAFETY: DiscoveryRecord is plain old data; all-zero is valid.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.pid_tgid = u64::from(child.pid()) << 32;
    record.hook_ts_ns = held.now_ns;
    held.queue
        .push_back(crate::discovery::pause::DiscoveryItem::Record(record));
    held.hooks.push(record.hook_ts_ns);
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the helper's SIGSTOP never held the child",
    );
    record.hook_ts_ns
}

struct HeldPauseIo<'a> {
    child: &'a OwnedChild,
    held: &'a mut HeldPause,
    signals: &'a SignalState,
}

impl crate::discovery::pause::PauseIo for HeldPauseIo<'_> {
    fn now_ns(&mut self) -> std::result::Result<u64, String> {
        self.held.now_ns += 1;
        Ok(self.held.now_ns)
    }

    fn wait_one_ms(&mut self) -> std::result::Result<(), String> {
        self.held.now_ns += 1_000_000;
        Ok(())
    }

    fn task_states(
        &mut self,
        pid: u32,
    ) -> std::result::Result<std::collections::BTreeMap<u32, u8>, String> {
        crate::discovery::pause::read_task_states(pid)
    }

    fn task_samples(
        &mut self,
        pid: u32,
    ) -> std::result::Result<
        std::collections::BTreeMap<u32, crate::discovery::pause::TaskSample>,
        String,
    > {
        crate::discovery::pause::read_task_samples(pid)
    }

    fn last_hook_attach_boot_ns(&mut self) -> Option<u64> {
        crate::discovery::pause::last_hook_attach_boot_ns()
    }

    fn boot_now_ns(&mut self) -> Option<u64> {
        crate::discovery::pause::boot_ns()
    }

    fn dequeue(
        &mut self,
    ) -> std::result::Result<Option<crate::discovery::pause::DiscoveryItem>, String> {
        self.held.dequeues += 1;
        Ok(self.held.queue.pop_front())
    }

    fn arm(
        &mut self,
        _: &mut crate::discovery::pause::HeldCell,
        _: &crate::discovery::pause::PauseAuthority,
    ) -> std::result::Result<crate::discovery::pause::ArmOutcome, String> {
        if let Some(error) = self.held.arm_error.clone() {
            return Err(error);
        }
        self.held.authorization = Some(p11scope_ebpf_common::PAUSE_ARMED);
        Ok(crate::discovery::pause::ArmOutcome::Armed)
    }

    fn authorization(
        &mut self,
        _: &crate::discovery::pause::HeldCell,
    ) -> std::result::Result<crate::discovery::pause::Authorization, String> {
        self.held.authorization_reads += 1;
        Ok(crate::discovery::pause::Authorization::of_scripted(self.held.authorization))
    }

    fn disarm(
        &mut self,
        _: &mut crate::discovery::pause::HeldCell,
        _: &crate::discovery::pause::PauseAuthority,
        quiet: Option<crate::attach::HooksQuiet>,
    ) -> std::result::Result<crate::discovery::pause::Disarmed, String> {
        Ok(crate::discovery::pause::Disarmed::of(
            crate::discovery::pause::Authorization::of_scripted(self.held.authorization.take()),
            quiet.as_ref(),
        ))
    }

    fn hooks_quiet(&mut self) -> Option<crate::attach::HooksQuiet> {
        self.held.hooks_stopped.then(crate::attach::HooksQuiet::for_test)
    }

    fn wait_hooks_out(&mut self, _: &mut crate::discovery::pause::HeldCell) -> bool {
        true
    }

    fn stop_landed(&mut self, _: u32) -> Result<bool, String> {
        Ok(true)
    }

    fn apply_batch(
        &mut self,
        records: Vec<p11scope_ebpf_common::DiscoveryRecord>,
        _: Option<u64>,
        _: bool,
        _: bool,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<
        crate::discovery::pause::PauseBatchOutcome,
        crate::discovery::pause::PauseBatchError,
    > {
        self.held.plan_changed |= self.held.batch_changes_plan && !records.is_empty();
        let mut outcome = crate::discovery::pause::PauseBatchOutcome::default();
        outcome.required_complete = self.held.required_complete;
        Ok(outcome)
    }

    fn account_unvalidated_records(&mut self, _: u64) {}

    fn reconcile_terminal_authority(
        &mut self,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn cleanup_terminal_batch_without_replay(
        &mut self,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn hand_back_terminal_batch(
        &mut self,
        _: &mut Option<crate::discovery::engine::TerminalBatch>,
    ) -> std::result::Result<(), String> {
        Ok(())
    }

    fn revalidate_after_release(
        &mut self,
        _: bool,
    ) -> std::result::Result<crate::discovery::pause::PauseRevalidationOutcome, String> {
        if self.held.deferred_revalidation
            && let Some(crate::discovery::pause::DiscoveryItem::Record(record)) =
                self.held.queue.pop_front()
        {
            let at = self.held.now_ns;
            return Ok(crate::discovery::pause::PauseRevalidationOutcome::Deferred(
                crate::discovery::pause::TimedItem::record_for_test(record, at),
            ));
        }
        Err("post-release revalidation is not part of shutdown".into())
    }

    fn marker_seen(&mut self) -> std::result::Result<bool, String> {
        Ok(false)
    }

    fn resume(&mut self, _: &crate::discovery::pause::PauseAuthority) -> std::result::Result<(), String> {
        self.held.resumes += 1;
        self.held.resumed_at.push(self.held.now_ns);
        self.child.pin().send_signal(libc::SIGCONT)?;
        // A cascade: the child's next loader hook consumes the successor
        // the cycle installed before this resume, right after it.
        if std::mem::take(&mut self.held.successor_on_resume)
            && self.held.authorization == Some(p11scope_ebpf_common::PAUSE_ARMED)
        {
            helper_stop(self.child, self.held);
        }
        Ok(())
    }

    fn detach_pause_links(&mut self) -> std::result::Result<(), String> {
        Ok(())
    }

    fn same_generation(&mut self, pid: u32, generation: u64) -> std::result::Result<bool, String> {
        Ok(pid == self.child.pid()
            && generation == self.child.generation().get()
            && self.child.pin().still_the_same())
    }

    fn original_exited(&mut self) -> std::result::Result<bool, String> {
        self.child.pin().original_exited()
    }

    fn cancelled(&mut self) -> std::result::Result<bool, String> {
        Ok(self.signals.interrupted())
    }
}

impl TickPauseIo for HeldPauseIo<'_> {
    fn plan_changed(&self) -> bool {
        self.held.plan_changed
    }
}

/// F-25 end to end, without BPF: the kernel consumed the pause arm and the
/// helper's SIGSTOP holds the owned child when the capture ends — by an
/// operator SIGTERM, by `--duration`, or by a capture error — before any
/// capture tick serviced the stop. The two steps `Owned::finish` runs
/// (coordinator cleanup, then settlement) must resume the held child,
/// report the stop that never confirmed (`auto`: partial; `always`: a
/// required refusal), and settle the child well inside one TERM grace
/// window: terminated, or handed back running — never left in T.
#[test]
fn shutdown_resumes_reports_and_settles_a_child_held_by_an_unserviced_pause() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    for policy in [cli::PausePolicy::Auto, cli::PausePolicy::Always] {
        for end in [
            CaptureEnd::Signal,
            CaptureEnd::DurationExpired,
            CaptureEnd::Error,
        ] {
            let case = format!("{policy:?}/{end:?}");
            let mut child = spawn(sleeper.to_str().unwrap(), &[]);
            let pid = child.pid();
            let signals = SignalState::new();
            let mut held = HeldPause::default();
            let mut coordinator = {
                let mut io = HeldPauseIo {
                    child: &child,
                    held: &mut held,
                    signals: &signals,
                };
                let mut coordinator = PauseCoordinator::preflight(policy, &child, &mut io).unwrap();
                assert_eq!(coordinator.arm(&mut io).unwrap(), ArmResult::Armed);
                coordinator
            };
            child.release().unwrap();

            // The loader hook fires: the kernel's exchange consumes the
            // arm, the helper's record is queued, and its SIGSTOP holds
            // the child.
            held.authorization = Some(p11scope_ebpf_common::PAUSE_REQUESTED);
            // SAFETY: DiscoveryRecord is plain old data; all-zero is valid.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = u64::from(child.pid()) << 32;
            // Stamped on the scripted clock at the arm's tick, as the
            // kernel stamps it after the exchange: never older than the arm.
            record.hook_ts_ns = held.now_ns;
            held.queue
                .push_back(crate::discovery::pause::DiscoveryItem::Record(record));
            child.pin().send_signal(libc::SIGSTOP).unwrap();
            wait_until(
                || original_child_is_stopped(child.pin().pidfd().unwrap()),
                "the helper's SIGSTOP never held the child",
            );

            if end == CaptureEnd::Signal {
                signals.observe(libc::SIGTERM);
            }
            let started = Instant::now();
            let cleanup = {
                held.hooks_stopped = true;
                let mut io = HeldPauseIo {
                    child: &child,
                    held: &mut held,
                    signals: &signals,
                };
                coordinator.cleanup(&mut io)
            };
            assert!(
                !original_child_is_stopped(child.pin().pidfd().unwrap()),
                "{case}: the child is still held stopped after cleanup"
            );
            assert_eq!(
                held.resumes, 1,
                "{case}: cleanup resumes the held child once"
            );
            assert_eq!(held.authorization, None, "{case}");
            if policy == cli::PausePolicy::Auto {
                assert!(cleanup.is_ok(), "{case}: {cleanup:?}");
                assert_eq!(
                    coordinator.counters(),
                    crate::discovery::pause::PauseCounters {
                        attempts: 1,
                        confirmed: 0,
                        partial: 1,
                        unavailable: 0,
                    },
                    "{case}: the stop that never confirmed must be reported as partial"
                );
                assert_eq!(coordinator.counters().status(), PauseStatus::Partial, "{case}");
            } else {
                let error = cleanup
                    .as_ref()
                    .expect_err("always refuses a stop that never confirmed");
                assert!(error.required() && !error.lifecycle(), "{case}: {error}");
                assert_eq!(coordinator.counters().confirmed, 0, "{case}");
            }

            let mut retained = Some(child);
            let mut pending = None;
            let mut exit_code = None;
            let mut requested_kill = false;
            let mut still_running = false;
            settle_owned_child(
                &mut retained,
                end,
                cleanup.is_ok(),
                false,
                &signals,
                &mut pending,
                &mut exit_code,
                &mut requested_kill,
                &mut still_running,
            )
            .unwrap();
            let elapsed = started.elapsed();

            assert!(
                elapsed < TERM_GRACE,
                "{case}: shutdown waited out a TERM grace window ({elapsed:?})"
            );
            if end == CaptureEnd::DurationExpired && cleanup.is_ok() {
                // `--duration` without `--kill-on-timeout` hands it back.
                assert_eq!(exit_code, None, "{case}");
                assert!(still_running, "{case}");
                let staged = pending.as_mut().expect("a staged running handoff");
                assert!(
                    !original_child_is_stopped(staged.pin().pidfd().unwrap()),
                    "{case}: a handed-back child is never left stopped"
                );
                staged.terminate_and_reap().unwrap();
            } else if end == CaptureEnd::Error || end == CaptureEnd::DurationExpired {
                // A capture error, or an expired duration whose pause
                // cleanup failed, hands the live child back running,
                // never stopped and never killed.
                assert_eq!(exit_code, None, "{case}");
                assert!(still_running, "{case}");
                assert!(pending.is_none(), "{case}: the error handoff commits");
                assert!(retained.is_none(), "{case}: the error handoff commits");
                assert_eq!(
                    unsafe { libc::kill(pid as libc::pid_t, 0) },
                    0,
                    "{case}: the error settlement killed the observed program"
                );
                assert_eq!(
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                    0,
                    "{case}"
                );
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                    pid as libc::pid_t,
                    "{case}"
                );
            } else {
                assert_eq!(
                    exit_code,
                    Some(128 + libc::SIGTERM),
                    "{case}: the resumed child must die by the SIGTERM it was sent"
                );
                assert!(!still_running, "{case}");
                assert!(retained.as_ref().unwrap().is_reaped(), "{case}");
                assert!(pending.is_none(), "{case}");
            }
        }
    }
}

/// One capture tick's pause step, composed as both capture loops compose
/// it for an owned explicit pause. The discovery gate asks `pause_stop_due`
/// between frames only.
/// - A pending stop runs the production between-frames step,
///   `pending_stop_pass`: all of `service_pending_stop` but its session
///   adapter.
/// - A frame pass services an armed pause through the same `service_pause`
///   entry that `drain_discovery_tick` calls. That wrapper, and its ordinary
///   fallback for a disabled policy, need BPF and do not arise here.
///
/// Returns the admitted pass and what the loop receives: the tick's
/// `(plan_changed, paused)`, or `Err` when the capture ends.
fn held_pause_tick(
    since_frame: Duration,
    drain: Duration,
    coordinator: &mut PauseCoordinator,
    io: &mut HeldPauseIo<'_>,
) -> (Option<DiscoveryPass>, Result<(bool, bool)>) {
    let pass = discovery_due(
        since_frame,
        drain,
        || pause_stop_due(coordinator, io),
        || false,
    );
    let handed = match pass {
        None => Ok((false, false)),
        Some(DiscoveryPass::PendingStop) => pending_stop_pass(coordinator, io),
        Some(DiscoveryPass::Frame) => {
            let serviced = service_pause(coordinator, io)
                .unwrap_or_else(|error| panic!("a frame pass failed: {error}"));
            assert!(serviced, "a frame pass must service an armed pause");
            Ok((io.plan_changed(), true))
        }
        // The held-child harness never stages discovery backlog: the
        // gate above always reports none, so this arm is unreachable.
        Some(DiscoveryPass::Backlog) => {
            unreachable!("held harness admits no backlog pass")
        }
    };
    (pass, handed)
}

/// One driven tick: the pass it admitted, then the `(plan_changed, paused)`
/// it handed the loop (both false when it ended the capture).
type HeldTick = (Option<DiscoveryPass>, bool, bool);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldStop {
    /// One helper stop, landing just after a frame.
    One,
    /// The same, and the successor its cycle installs is consumed right
    /// after that cycle's resume, so `observe_resumed` only acknowledges it.
    Cascade,
    /// The cascade with the first stop serviced by a frame, so only the
    /// successor waits between frames.
    CascadeAfterFrame,
    /// One stop whose required attachment fails: a genuinely failed cycle.
    Failed,
    /// One stop, with an operator stop already pending on the tick.
    Signalled,
}

#[derive(Debug, PartialEq, Eq)]
struct HeldStopOutcome {
    case: HeldStop,
    policy: cli::PausePolicy,
    /// The first two ticks.
    first_ticks: [HeldTick; 2],
    /// A tick's pause failure ended the capture.
    ended_by_pause_failure: bool,
    /// Whether the child was still stopped after the last tick.
    held_after_ticks: bool,
    counters_after_ticks: crate::discovery::pause::PauseCounters,
    /// After the capture's cleanup: the counters the report renders, and
    /// whether cleanup refused the run.
    counters_after_cleanup: crate::discovery::pause::PauseCounters,
    cleanup_refused: bool,
    resumes: usize,
    /// The scripted I/O of the idle ticks after the first two.
    idle_authorization_reads: usize,
    idle_dequeues: usize,
}
