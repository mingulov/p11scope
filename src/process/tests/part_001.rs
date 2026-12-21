
    /// A loader pin verifies its live incarnation and refuses every
    /// other shape: a changed start time (exit or PID reuse, however
    /// the pid was reallocated), a changed mount namespace, and an
    /// unallocated pid. Each trigger refuses even though the pid
    /// itself may still name a live process.
    #[test]
    fn loader_pid_pin_verifies_the_live_self_and_rejects_a_changed_incarnation() {
        let live = LoaderPid::for_self_for_test().expect("pin the live test process");
        assert_eq!(live.verify(), Ok(()));
        let reused = LoaderPid::for_test(
            live.pid(),
            live.start_time_for_test().wrapping_add(1),
            live.mount_namespace_for_test(),
        );
        assert_eq!(reused.verify(), Err(LoaderPidMismatch::ExitedOrReused));
        let moved_namespace = {
            let namespace = live.mount_namespace_for_test();
            LoaderPid::for_test(
                live.pid(),
                live.start_time_for_test(),
                MountNamespaceId {
                    device: namespace.device ^ 1,
                    inode: namespace.inode,
                },
            )
        };
        assert_eq!(
            moved_namespace.verify(),
            Err(LoaderPidMismatch::NamespaceChanged)
        );
        assert_eq!(
            LoaderPid::dead_for_test(u32::MAX).verify(),
            Err(LoaderPidMismatch::ExitedOrReused)
        );
    }

    #[test]
    fn tracker_tasks_row_moves_with_admission() {
        let domain = crate::events::EventsDomain::test_standin(7);
        let id = domain.id();
        let mut tracker = Tracker::for_producer(domain, 100);
        assert_eq!(tracker.memory_tasks_row().len, 0);
        let image = |cookie: u64| p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        };
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert!(tracker.admit_history(id, 4243, image(2), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        // Re-admitting a live cookie admits no second task.
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        assert!(tracker.memory_tasks_row().bytes > 0);
    }

    #[test]
    fn mountinfo_is_read_only_after_the_fd_is_open_with_retained_rechecks() {
        let events = RefCell::new(Vec::new());
        let (opened, mountinfo) = open_then_mountinfo_checked(
            || {
                events.borrow_mut().push("check");
                Ok(())
            },
            || {
                events.borrow_mut().push("open");
                Ok(17)
            },
            || {
                events.borrow_mut().push("mountinfo");
                Ok::<String, String>("17 1 8:1 / / rw - ext4 /dev/root rw\n".into())
            },
        )
        .unwrap();

        assert_eq!(opened, 17);
        assert!(mountinfo.starts_with("17 1 8:1"));
        assert_eq!(
            *events.borrow(),
            ["check", "open", "check", "mountinfo", "check"],
            "a table read before the fd open, or without both later rechecks, can authorize the wrong mount"
        );
    }

    #[test]
    fn a_changed_mount_namespace_after_open_is_rejected_before_table_use() {
        let retained = MountNamespaceId {
            device: 1,
            inode: 11,
        };
        let changed = MountNamespaceId {
            device: 1,
            inode: 12,
        };
        let checks = Cell::new(0);
        let table_reads = Cell::new(0);
        let error = open_then_mountinfo_checked(
            || {
                let current = if checks.get() == 0 { retained } else { changed };
                checks.set(checks.get() + 1);
                ensure_same_mount_namespace(retained, current)
            },
            || Ok(()),
            || {
                table_reads.set(table_reads.get() + 1);
                Ok(String::new())
            },
        )
        .expect_err("a namespace switch after open must fail closed");

        assert!(error.contains("mount namespace changed"), "{error}");
        assert_eq!(checks.get(), 2, "the fd open needs an immediate recheck");
        assert_eq!(
            table_reads.get(),
            0,
            "a changed view must not supply a table"
        );
    }

    /// Mutation caught: deleting either generation check around a target operation
    /// would let the caller continue to its next `/proc/<pid>` action after reuse.
    #[test]
    fn a_generation_change_stops_before_the_next_target_action() {
        let checks = Cell::new(0);
        let actions = Cell::new(0);
        let first = run_while_same_with(
            || {
                checks.set(checks.get() + 1);
                checks.get() == 1
            },
            || actions.set(actions.get() + 1),
        );
        let mut later_action = false;
        if first.is_ok() {
            later_action = true;
        }

        assert!(
            first.is_err(),
            "a change during the action must fail closed"
        );
        assert_eq!(checks.get(), 2, "the action needs pre/post checks");
        assert_eq!(actions.get(), 1, "only the guarded action may have run");
        assert!(
            !later_action,
            "no later target action may follow the mismatch"
        );
    }

    /// Mutation caught: treating a failed pidfd readiness check as `Ok(false)`
    /// would authorize a process generation whose identity could not be verified.
    #[test]
    fn a_pidfd_poll_error_is_never_generation_evidence() {
        assert_eq!(
            pidfd_generation_with(|| Ok(false)),
            GenerationProof::Current
        );
        assert_eq!(pidfd_generation_with(|| Ok(true)), GenerationProof::Changed);
        assert_eq!(
            pidfd_generation_with(|| Err(io::Error::from(io::ErrorKind::Interrupted))),
            GenerationProof::Unknown
        );
    }

    /// The `/proc` fallback mapping: only an equal start time is
    /// `Current`; an unreadable entry is `Unknown` even with no retained
    /// start time (the old bool answered "same" there via `None == None`),
    /// and a missing baseline never proves `Changed` (no retained value
    /// for the readable current one to differ from).
    #[test]
    fn proc_fallback_maps_unreadable_start_time_to_unknown() {
        assert_eq!(
            proc_generation_with(Some(7), Ok(7)),
            GenerationProof::Current
        );
        assert_eq!(
            proc_generation_with(Some(7), Ok(8)),
            GenerationProof::Changed
        );
        assert_eq!(proc_generation_with(None, Ok(8)), GenerationProof::Unknown);
        let missing = || Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            proc_generation_with(Some(7), missing()),
            GenerationProof::Unknown
        );
        assert_eq!(
            proc_generation_with(None, missing()),
            GenerationProof::Unknown
        );
    }

    /// End to end over a real child: a pidfd pin reads `Current` while
    /// the child lives and `Changed` once it is reaped. The fallback arm
    /// reads `Current` for the live test process with its real start
    /// time, `Changed` for a wrong one, and `Unknown` over a pid that can
    /// never exist (an unreadable `/proc` entry proves no generation; the
    /// reaped-pid shape stays with the pidfd-denial helper phases, which
    /// control the lifecycle instead of racing pid reuse).
    #[test]
    fn generation_sameness_tracks_a_live_child_and_an_unreadable_proc_entry() {
        let (pin, mut child) = live_pin_and_child();
        assert_eq!(pin.generation_sameness(), GenerationProof::Current);
        assert!(pin.still_the_same());
        child.0.kill().expect("stop the child");
        child.0.wait().expect("reap the child");
        assert_eq!(pin.generation_sameness(), GenerationProof::Changed);
        assert!(!pin.still_the_same());

        let own = std::process::id();
        let own_start = process_start_time(own).expect("the test process start time");
        let current = PidPin::test_pidfd_fallback(own, Some(own_start));
        assert_eq!(current.generation_sameness(), GenerationProof::Current);
        let wrong_start = PidPin::test_pidfd_fallback(own, Some(u64::MAX));
        assert_eq!(wrong_start.generation_sameness(), GenerationProof::Changed);
        let unallocated = PidPin::test_pidfd_fallback(1_000_000_000, Some(1));
        assert_eq!(unallocated.generation_sameness(), GenerationProof::Unknown);
    }

    #[test]
    fn root_fence_owned_poll_error_is_not_a_timeout() {
        // Own both pipe ends: dropping the reader makes poll report POLLERR.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let fd: OwnedFd = writer.into();
        assert!(pidfd_ready_with_timeout(&fd, 0).is_err());
    }

    #[test]
    fn original_exit_probe_distinguishes_exit_from_transport_failure() {
        assert!(!pidfd_exited_with(|| Ok(false)).unwrap());
        assert!(pidfd_exited_with(|| Ok(true)).unwrap());
        assert_eq!(
            pidfd_exited_with(|| Err(io::Error::from(io::ErrorKind::Interrupted)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );

        assert!(!proc_generation_exited(10, Ok(10)).unwrap());
        assert!(proc_generation_exited(10, Ok(11)).unwrap());
        assert!(
            proc_generation_exited(10, Err(io::Error::from(io::ErrorKind::NotFound)),).unwrap()
        );
        assert_eq!(
            proc_generation_exited(10, Err(io::Error::from(io::ErrorKind::PermissionDenied)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    /// A no-op SIGURG disposition for EINTR injection, restored on drop.
    /// Signals are aimed at one thread with `pthread_kill`, so concurrent
    /// tests are undisturbed; the handler does nothing, which is
    /// behaviorally identical to SIGURG's default ignore.
    struct SigurgNoop {
        previous: libc::sigaction,
    }

    extern "C" fn sigurg_noop_handler(_signal: libc::c_int) {}

    impl SigurgNoop {
        fn install() -> Self {
            // SAFETY: zeroed sigaction with an empty mask and no flags (in
            // particular no SA_RESTART, so a signal during poll surfaces as
            // EINTR exactly like the second SIGINT in production).
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction =
                sigurg_noop_handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: installing a signal-safe no-op handler; the old
            // disposition is restored by Drop, including on panic.
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGURG, &action, &mut previous) },
                0
            );
            Self { previous }
        }
    }

    impl Drop for SigurgNoop {
        fn drop(&mut self) {
            // SAFETY: restoring the previously installed disposition.
            unsafe {
                libc::sigaction(libc::SIGURG, &self.previous, std::ptr::null_mut());
            }
        }
    }

    /// Sends SIGURG at `target` until `stop` is set. The tight loop keeps a
    /// signal pending nearly always, so a `poll` on the target thread is
    /// interrupted the way the second SIGINT interrupts teardown.
    fn pummel_with_sigurg(
        target: libc::pthread_t,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        // musl's `pthread_t` is a raw pointer, which is not `Send`.
        struct Target(libc::pthread_t);
        // SAFETY: the handle is only passed back to `pthread_kill`, which
        // accepts it from any thread of the process.
        unsafe impl Send for Target {}
        impl Target {
            fn get(&self) -> libc::pthread_t {
                self.0
            }
        }
        let target = Target(target);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // SAFETY: pthread_kill to a live test thread with a valid signal.
                unsafe {
                    libc::pthread_kill(target.get(), libc::SIGURG);
                }
            }
        })
    }

    /// A `sleep` child that is always killed and reaped, including when
    /// an assertion panics: leaked sleeps would hold their pids for 30 s.
    struct SleepChild(std::process::Child);

    impl Drop for SleepChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn live_pin_and_child() -> (PidPin, SleepChild) {
        let child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a live child to pin");
        let pin = PidPin::open(child.id()).expect("pinning the live child");
        assert!(
            pin.pidfd().is_ok(),
            "the test needs a pidfd pin: a /proc fallback never EINTRs, so it cannot prove the retry"
        );
        (pin, SleepChild(child))
    }

    #[test]
    fn leader_exit_probe_real_single_thread_and_fallback_stay_unresolved_until_exit() {
        use leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
        let (pin, mut child) = live_pin_and_child();
        assert_eq!(
            pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::Unresolved
        );
        let fallback = PidPin {
            pid: pin.pid(),
            pidfd: None,
            start_time: pin.start_time(),
            shared_charge: None,
        };
        assert_eq!(
            fallback.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::Unresolved
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(
            pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::GroupExited
        );
    }

    #[test]
    fn leader_exit_probe_real_zombie_leader_keeps_one_or_two_live_workers() {
        use leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("workers.c");
        let executable = dir.path().join("workers");
        std::fs::write(
            &source,
            r#"
#include <pthread.h>
#include <unistd.h>
static void *worker(void *unused) {
    (void)unused;
    for (;;) pause();
    return 0;
}
int main(int argc, char **argv) {
    (void)argv;
    pthread_t threads[2];
    int n = argc > 1 ? 2 : 1;
    for (int i = 0; i < n; i++)
        if (pthread_create(&threads[i], 0, worker, 0) != 0) return 2;
    pthread_exit(0);
}
"#,
        )
        .unwrap();
        assert!(
            Command::new("gcc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
                .arg(&source)
                .arg("-o")
                .arg(&executable)
                .status()
                .unwrap()
                .success()
        );
        for two in [false, true] {
            let mut command = Command::new(&executable);
            if two {
                command.arg("two");
            }
            command.die_with_parent();
            let child = SleepChild(command.spawn().unwrap());
            let pin = PidPin::open(child.0.id()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !process_is_zombie(pin.pid()) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                process_is_zombie(pin.pid()),
                "fixture reaches the real zombie-leader boundary"
            );
            assert_eq!(
                pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
                LeaderExitObservation::LiveNonleader,
                "two_workers={two}"
            );
            assert_eq!(pin.original_exited(), Ok(false));
        }
    }

    /// A signal landing in a finite pidfd wait retries to the deadline
    /// instead of failing: the second SIGINT during teardown must not
    /// turn the exit probe into an error that drops the report.
    #[test]
    fn a_signal_during_a_finite_pidfd_wait_does_not_fail_the_wait() {
        let (pin, _child) = live_pin_and_child();
        let _sigurg = SigurgNoop::install();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // SAFETY: pthread_self names the calling test thread.
        let target = unsafe { libc::pthread_self() };
        let sender = pummel_with_sigurg(target, Arc::clone(&stop));
        let start = Instant::now();
        let ready = pin.wait_ready(Some(Duration::from_millis(400)));
        let elapsed = start.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().expect("the sender thread joins");
        assert!(
            !ready.expect("a signal during a finite wait retries, never fails"),
            "a live child is never ready"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "a finite wait stays finite: {elapsed:?}"
        );
    }

    /// Timeout-zero exit probes under signals also retry: `original_exited`
    /// is the teardown observation, and one EINTR there used to veto the
    /// whole report.
    #[test]
    fn signals_during_timeout_zero_exit_probes_do_not_fail_them() {
        let (pin, _child) = live_pin_and_child();
        let _sigurg = SigurgNoop::install();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // SAFETY: pthread_self names the calling test thread.
        let target = unsafe { libc::pthread_self() };
        let sender = pummel_with_sigurg(target, Arc::clone(&stop));
        let mut failures = 0u32;
        let mut first = None;
        for _ in 0..2000 {
            match pin.original_exited() {
                Ok(false) => {}
                other => {
                    failures += 1;
                    if first.is_none() {
                        first = Some(format!("{other:?}"));
                    }
                }
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().expect("the sender thread joins");
        assert_eq!(
            failures, 0,
            "2000 live-child probes under signals, first failure: {first:?}"
        );
    }

    /// Healthy twin: a finite wait with no signals times out unready.
    #[test]
    fn a_finite_pidfd_wait_without_signals_times_out_unready() {
        let (pin, _child) = live_pin_and_child();
        assert!(
            !pin.wait_ready(Some(Duration::from_millis(50)))
                .expect("an unobstructed wait succeeds")
        );
    }

    /// Healthy twin: timeout-zero probes with no signals report a live child.
    #[test]
    fn timeout_zero_exit_probes_without_signals_report_a_live_child() {
        let (pin, _child) = live_pin_and_child();
        assert_eq!(pin.original_exited(), Ok(false));
    }

    /// Scripted twin of the live probe test: interrupted non-blocking
    /// polls retry with the same timeout until one succeeds.
    #[test]
    fn pidfd_poll_retries_interrupted_probes_until_one_succeeds() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Ok(false),
        ]));
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(0, Instant::now, |timeout| {
            seen.borrow_mut().push(timeout);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect("retries end in the scripted result");
        assert!(!ready);
        assert_eq!(*seen.borrow(), vec![0, 0, 0]);
    }

    /// A finite wait under constant interruption still ends at its
    /// deadline: signals retry, they never stretch the wait into an
    /// infinite one.
    #[test]
    fn pidfd_poll_stops_retrying_a_finite_wait_at_its_deadline() {
        let start = Instant::now();
        let ticks = Cell::new(0u32);
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(
            500,
            || {
                let tick = ticks.get();
                ticks.set(tick + 1);
                start + Duration::from_millis(u64::from(tick) * 100)
            },
            |timeout| {
                seen.borrow_mut().push(timeout);
                Err(io::Error::from_raw_os_error(libc::EINTR))
            },
        )
        .expect("an expired deadline is a timeout, not an error");
        assert!(!ready);
        let seen = seen.borrow();
        assert!(
            seen.len() <= 7,
            "retries stop at the deadline: {} polls",
            seen.len()
        );
        assert!(
            seen.windows(2).all(|pair| pair[1] <= pair[0]),
            "remaining timeouts never grow: {seen:?}"
        );
        assert!(
            seen.iter().all(|timeout| *timeout > 0),
            "a live deadline always polls positively: {seen:?}"
        );
    }

    /// Only interruption retries: any other poll failure propagates with
    /// its kind intact, after the interruptions before it.
    #[test]
    fn pidfd_poll_propagates_non_interrupt_errors_unchanged() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]));
        let calls = Cell::new(0u32);
        let error = pidfd_poll_retry_with(0, Instant::now, |_| {
            calls.set(calls.get() + 1);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect_err("a non-interrupt failure must propagate");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.get(), 2);
    }

    /// Only scheduling/allocation pressure and signal delivery retry: a
    /// missing process, a refusal, or a malformed read never does.
    #[test]
    fn transient_probe_errors_cover_pressure_and_signals_only() {
        for transient in [
            io::Error::from(io::ErrorKind::WouldBlock),
            io::Error::from_raw_os_error(libc::EAGAIN),
            io::Error::from(io::ErrorKind::Interrupted),
            io::Error::from_raw_os_error(libc::EINTR),
            io::Error::from(io::ErrorKind::OutOfMemory),
            io::Error::from_raw_os_error(libc::ENOMEM),
        ] {
            assert!(
                is_transient_probe_error(&transient),
                "{transient:?} must retry"
            );
        }
        for permanent in [
            io::Error::from(io::ErrorKind::NotFound),
            io::Error::from_raw_os_error(libc::ENOENT),
            io::Error::from(io::ErrorKind::PermissionDenied),
            io::Error::from(io::ErrorKind::IsADirectory),
            io::Error::from(io::ErrorKind::InvalidData),
        ] {
            assert!(
                !is_transient_probe_error(&permanent),
                "{permanent:?} must report at once"
            );
        }
    }

    /// Scripted twin of the interruption test: allocation pressure retries
    /// with the same timeout until one probe succeeds.
    #[test]
    fn pidfd_poll_retries_out_of_memory_until_one_succeeds() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from_raw_os_error(libc::ENOMEM)),
            Err(io::Error::from(io::ErrorKind::OutOfMemory)),
            Ok(false),
        ]));
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(0, Instant::now, |timeout| {
            seen.borrow_mut().push(timeout);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect("retries end in the scripted result");
        assert!(!ready);
        assert_eq!(*seen.borrow(), vec![0, 0, 0]);
    }

    /// A persistently pressured kernel stays fail-fast: the bound caps the
    /// retries and the last pressure error reports unchanged.
    #[test]
    fn pidfd_poll_gives_up_out_of_memory_after_the_bound() {
        let calls = Cell::new(0u32);
        let error = pidfd_poll_retry_with(0, Instant::now, |_| {
            calls.set(calls.get() + 1);
            Err(io::Error::from_raw_os_error(libc::ENOMEM))
        })
        .expect_err("exhausted retries must propagate");
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(calls.get(), TRANSIENT_PROBE_RETRIES + 1);
    }

    /// Mutation caught: classifying a changed `/proc` start time as an exit
    /// would grant a later process at the reused numeric PID terminal authority.
    #[test]
    fn original_generation_state_distinguishes_exit_from_pid_reuse() {
        let current_reads = Cell::new(0);
        assert_eq!(
            original_generation_state_with(Some(Ok(false)), None, || {
                current_reads.set(current_reads.get() + 1);
                Ok(10)
            })
            .unwrap(),
            OriginalGenerationState::Current
        );
        assert_eq!(
            current_reads.get(),
            0,
            "a live pidfd is already exact generation evidence"
        );

        assert_eq!(
            original_generation_state_with(None, Some(10), || Ok(10)).unwrap(),
            OriginalGenerationState::Current
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || Ok(11)).unwrap(),
            OriginalGenerationState::Reused
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || {
                Err(io::Error::from(io::ErrorKind::NotFound))
            })
            .unwrap(),
            OriginalGenerationState::Exited
        );
        assert_eq!(
            original_generation_state_with(Some(Ok(true)), Some(10), || Ok(10)).unwrap(),
            OriginalGenerationState::Exited,
            "an exited pidfd can still have a same-generation zombie in /proc"
        );

        assert_eq!(
            original_generation_state_with(
                Some(Err(io::Error::from(io::ErrorKind::Interrupted))),
                Some(10),
                || Ok(10)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            original_generation_state_with(None, None, || Ok(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other,
            "missing retained start time is unknown, never exit"
        );
    }

    #[test]
    fn original_pidfd_is_the_only_signal_authority() {
        let mut child = Command::new("sleep")
            .arg("10")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pin = PidPin::open(child.id()).unwrap();
        pin.probe_signal_authority().unwrap();
        assert_eq!(
            pin.pidfd().unwrap().as_raw_fd(),
            pin.pidfd.as_ref().unwrap().as_raw_fd()
        );
        pin.send_signal(libc::SIGTERM).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));

        let fallback = PidPin {
            shared_charge: None,
            pid: std::process::id(),
            pidfd: None,
            start_time: process_start_time(std::process::id()).ok(),
        };
        assert!(fallback.probe_signal_authority().is_err());
        assert_eq!(fallback.pidfd().unwrap_err().kind(), io::ErrorKind::Other);
        assert!(fallback.send_signal(0).is_err());
    }

    #[test]
    fn nofile_raise_is_monotonic_and_reports_a_usable_budget() {
        fn soft_limit() -> libc::rlim_t {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: same valid-pointer pattern as raise_nofile.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur
        }
        let before = soft_limit();
        let budget = raise_nofile().expect("raise reports a budget");
        assert!(
            soft_limit() >= before,
            "raise must never shrink the soft limit"
        );
        assert!(
            budget >= RESERVED_FDS,
            "budget must cover reserved fds: {budget}"
        );
    }

    #[test]
    fn low_pidfd_budget_demotes_without_global_failure() {
        let mut child = Command::new("sleep")
            .arg("1")
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut tracker = Tracker::with_limits(1, 4);
        tracker.identify(std::process::id());
        tracker.identify(child.id());
        assert!(tracker.evidence().fallbacks >= 1);
        assert_eq!(tracker.evidence().failures, 0);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn whole_process_exit_becomes_a_retirement() {
        let mut child = Command::new("sleep")
            .arg("1")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut tracker = Tracker::with_limits(4, 4);
        let key = tracker.identify(pid).key;
        child.kill().unwrap();
        child.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if tracker.poll_exited().contains(&key) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pidfd/fallback did not observe child exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn process_view_records_its_monotonic_admission_boundary() {
        let before = crate::attach::monotonic_ns().unwrap();
        let view = ProcessView::open(ProcessViewId(7), std::process::id()).unwrap();
        let after = crate::attach::monotonic_ns().unwrap();

        assert!((before..=after).contains(&view.admitted_ns()));
    }

    #[test]
    fn lifecycle_event_must_follow_this_exact_view_admission() {
        let view = ProcessView::open(ProcessViewId(8), std::process::id()).unwrap();

        assert!(!view.matches_lifecycle_event(view.pid(), view.admitted_ns().saturating_sub(1),));
        assert!(!view.matches_lifecycle_event(view.pid().wrapping_add(1), u64::MAX));
        assert!(view.matches_lifecycle_event(view.pid(), view.admitted_ns()));
    }

    #[test]
    fn admission_clock_is_read_only_after_identity_validation() {
        let order = Cell::new(0);
        let (retained, admitted_ns) = validated_with_admission_time(
            || {
                order.set(1);
                Ok("new generation")
            },
            || {
                assert_eq!(order.get(), 1);
                Some(2)
            },
        )
        .unwrap();

        assert_eq!(retained, "new generation");
        assert_eq!(admitted_ns, 2);
        assert!(1 < admitted_ns, "an older generation event is excluded");
    }

    /// fix5 review, finding 4. Exit proof has to *be* proof: a `/proc` entry
    /// that is refused (hidepid, a foreign user) or unparsable says nothing
    /// about whether the process is still there, and every other suppression
    /// in this family degrades to "still a loss" on error. Only NotFound —
    /// the pid names no process — is the proof.
    #[test]
    fn only_a_missing_process_is_proof_of_exit() {
        assert!(gone_from(Err(io::Error::from(io::ErrorKind::NotFound))));
        assert!(!gone_from(Ok(12345)));
        assert!(
            !gone_from(Err(io::Error::from_raw_os_error(libc::EACCES))),
            "a refused /proc entry is not an exit"
        );
        assert!(
            !gone_from(Err(io::Error::new(io::ErrorKind::InvalidData, "stat comm"))),
            "an unparsable stat line is not an exit"
        );
        assert!(
            !generation_gone(std::process::id()),
            "this process is alive"
        );
    }

    /// One parse of one stat line yields both the generation and its
    /// parent; a malformed ppid keeps the good start_time instead of
    /// collapsing the pair, and comm soup never leaks into the fields.
    #[test]
    fn stat_pair_parses_once_and_degrades_fieldwise() {
        let stat = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
        assert_eq!(stat_pair_from_stat(stat), (Some(300), Some(1)));
        assert_eq!(start_time_from_stat(stat).unwrap(), 300);
        let bad_ppid = "123 (a) b (c) S xx 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
        assert_eq!(
            stat_pair_from_stat(bad_ppid),
            (Some(300), None),
            "a malformed ppid keeps the good start_time"
        );
        let bad_start = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 xx 0";
        assert_eq!(stat_pair_from_stat(bad_start), (None, Some(1)));
        assert_eq!(stat_pair_from_stat(""), (None, None));
        assert_eq!(stat_pair_from_stat("123 no-paren-here"), (None, None));
        assert_eq!(
            stat_pair_from_stat("123 (x) S 1"),
            (None, Some(1)),
            "a present ppid parses even when starttime is missing"
        );
    }
