
/// The exec pipe can end while `/proc` still shows the old program, or a new
/// memory that is not filled in (Linux 7.4). The exec is confirmed only when
/// the new program shows.
#[test]
fn an_exec_is_confirmed_when_proc_shows_the_new_program() {
    let old = ProgramLook::Shown([1, 2, 3, 4, 5]);
    let mut child = spawn("/bin/sleep", &["60"]);
    let half = ProgramLook::Shown([9, 2, 3, 4, 5]);
    child.scripted_looks = [old, old, old, ProgramLook::Empty, half, ProgramLook::Empty].into();
    child.release().unwrap();
    assert!(child.scripted_looks.is_empty());
    assert!(child.exec_confirmed && child.released);
    child.terminate_and_reap().unwrap();
}

/// The kernel writes the record of an exec after `/proc` shows the program. The
/// start is confirmed after the record, and what is stamped then is later.
#[test]
fn an_exec_is_confirmed_after_its_record() {
    let mut asked = 0;
    let mut recorded_at = None;
    let mut child = spawn("/bin/sleep", &["60"]);
    let deadline = Instant::now() + EXEC_HANDOFF_TIMEOUT;
    let recorded = || {
        asked += 1;
        if asked == 4 {
            recorded_at = crate::attach::monotonic_ns();
        }
        Some(asked >= 4)
    };
    child.release_until_recorded(deadline, || None, recorded).unwrap();
    assert_eq!(asked, 4);
    assert!(child.exec_confirmed && child.release_ns() >= recorded_at);
    child.terminate_and_reap().unwrap();

    // A lost record does not stop the program.
    let mut child = spawn("/bin/sleep", &["60"]);
    let deadline = Instant::now() + EXEC_HANDOFF_TIMEOUT;
    child.release_until_recorded(deadline, || None, || Some(false)).unwrap();
    assert!(child.exec_confirmed && child.still_running());
    child.terminate_and_reap().unwrap();
}

/// p11scope that starts itself without address randomisation has the places of
/// the old program again. The record says that it is the new one; without one
/// nothing does. A memory that is not filled in is never taken.
#[test]
fn a_recorded_exec_is_confirmed_with_the_places_of_the_old_program() {
    let old = ProgramLook::Shown([1, 2, 3, 4, 5]);
    let mut child = spawn("/bin/sleep", &["60"]);
    let looks = [old, ProgramLook::Empty, ProgramLook::Hidden(None), old, old];
    child.scripted_looks = looks.into();
    let deadline = Instant::now() + EXEC_HANDOFF_TIMEOUT;
    child.release_until_recorded(deadline, || None, || Some(true)).unwrap();
    assert!(child.scripted_looks.is_empty());
    assert_eq!(child.program, Some(old));
    child.terminate_and_reap().unwrap();
}

/// A program that never shows ends the start with its own error, and the child
/// is killed where it stands.
#[test]
fn a_program_that_never_shows_is_a_named_error() {
    let old = ProgramLook::Shown([1, 2, 3, 4, 5]);
    let mut child = spawn("/bin/sleep", &["60"]);
    child.scripted_looks = vec![old; 100_000].into();
    let deadline = Instant::now() + Duration::from_millis(500);
    let error = child.release_until(deadline, || None).unwrap_err();
    assert_eq!(
        error.to_string(),
        "exec handoff new program: the kernel did not show the started program in time"
    );
    assert!(!child.exec_confirmed && !child.released);
    assert_eq!(child.wait_for(None, false).unwrap(), ChildOutcome::Exited(137));
}

/// The kernel hides the places in memory of a program that its user may not
/// read. The start of one is confirmed all the same.
#[test]
fn a_program_that_the_observer_may_not_look_into_starts() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let (shell, script) = (directory.path().join("sh"), directory.path().join("script"));
    std::fs::copy("/bin/sh", &shell).unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o111)).unwrap();
    std::fs::write(&script, format!("#!{}\nsleep 60\n", shell.display())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = spawn(script.to_str().unwrap(), &[]);
    child.release().unwrap();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // A `/proc` with `hidepid` hides the process as well.
    let hidden = [ProgramLook::Unseen, ProgramLook::Hidden(None)].map(|look| std::mem::discriminant(&look));
    let shown = std::mem::discriminant(&child.program.unwrap());
    assert_eq!(hidden.contains(&shown), !root);
    child.terminate_and_reap().unwrap();
}

/// A program that starts another one in its place at once is confirmed, but
/// what `/proc` shows then is not taken for the first one.
#[test]
fn a_second_program_is_not_taken_for_the_confirmed_one() {
    let mut child = spawn("/bin/sleep", &["60"]);
    child.release().unwrap();
    let confirmed = child.program;
    assert!(child.revalidate_after_exec().unwrap());
    // Standin for the second start: the same file, another memory.
    child.program = Some(ProgramLook::Shown([1, 2, 3, 4, 5]));
    assert!(!child.revalidate_after_exec().unwrap());
    child.program = confirmed;
    child.terminate_and_reap().unwrap();
}

/// What is read of a child right after its start is about the new program, also
/// when that runs the same file as the old one or ends at once.
#[test]
fn a_released_child_shows_its_own_environment_at_once() {
    let mark = OsString::from("OWN_START_MARK");
    let identity = || ChildIdentity::for_run_selection(None).unwrap();
    for round in 0..10 {
        let value = OsString::from(round.to_string());
        let variables = vec![(mark.clone(), value)];
        let mut child =
            OwnedChild::spawn_for_test("/bin/sleep".into(), vec!["60".into()], identity(), variables)
                .unwrap();
        child.release().unwrap();
        let shown = std::fs::read(format!("/proc/{}/environ", child.pid())).unwrap();
        let wanted = format!("OWN_START_MARK={round}\0");
        assert!(String::from_utf8_lossy(&shown).contains(&wanted), "round {round}: {shown:?}");
        child.terminate_and_reap().unwrap();
        let mut short = spawn("/bin/true", &[]);
        short.release().unwrap();
        assert_eq!(short.wait_for(None, false).unwrap(), ChildOutcome::Exited(0));
    }
}

/// F-T4-1: a handoff that fails after the release byte was written kills
/// the pre-exec child on the spot. Nothing between that failure and
/// settlement can let it take the byte and run the abandoned command:
/// here an outside SIGCONT stands in for anything that resumes it while
/// the coordinator cleans up. Covers a deadline and a cancellation that
/// is observed only after the write.
#[test]
fn a_failed_handoff_kills_the_pre_exec_child_before_anything_can_resume_it() {
    for cancel in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("ran");
        let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
        wait_for_session_leader(&child);
        let outside = duplicate_fd(child.pin().pidfd().unwrap());
        child.pin().send_signal(libc::SIGSTOP).unwrap();
        wait_until(
            || original_child_is_stopped(outside.as_fd()),
            "the pre-exec child never stopped behind its barrier",
        );

        let written = std::cell::Cell::new(false);
        // Both arms share the long deadline. The cancel=false arm
        // forces its Deadline the way the cancel=true arm forces its
        // cancellation: the pending hook runs only after the release
        // byte was written, so waiting it past the deadline reaches
        // the Deadline path deterministically instead of racing a
        // 40 ms stall through the checks before the write.
        let deadline = Instant::now() + Duration::from_millis(5_000);
        let result = child.release_until_with_pending(
            deadline,
            || (cancel && written.get()).then_some(libc::SIGTERM),
            || {
                written.set(true);
                if !cancel {
                    while Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            },
        );
        assert!(
            written.get(),
            "cancel={cancel}: the release byte was never written"
        );
        if cancel {
            assert!(
                matches!(result, Err(ExecHandoffError::Cancelled(libc::SIGTERM))),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(ExecHandoffError::Deadline)),
                "{result:?}"
            );
        }
        assert!(!child.released);

        // Something resumes the child before settlement runs. Best effort:
        // a child the handoff already killed may be gone.
        // SAFETY: the duplicated original pidfd is live for this call.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                outside.as_raw_fd(),
                libc::SIGCONT,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        assert!(
            child
                .pin()
                .wait_ready(Some(Duration::from_secs(5)))
                .unwrap(),
            "cancel={cancel}: the abandoned child neither died nor exited"
        );
        assert_eq!(
            child
                .terminate_with_grace(Duration::from_millis(20))
                .unwrap(),
            128 + libc::SIGKILL,
            "cancel={cancel}: the abandoned child must die by the handoff's SIGKILL"
        );
        assert!(
            !marker.exists(),
            "cancel={cancel}: the abandoned command ran"
        );
    }
}

/// F-T4-1: graceful settlement is for a running command. A child that
/// never confirmed an exec (never released at all, and held in T from
/// outside) is killed where it stands by both settlement paths. It is
/// never resumed, and never sent a stop signal it would sit on through a
/// grace window.
#[test]
fn an_unconfirmed_child_is_killed_where_it_stands_on_either_settlement_path() {
    for signal_path in [false, true] {
        let mut child = spawn("/bin/true", &[]);
        wait_for_session_leader(&child);
        let pidfd = duplicate_fd(child.pin().pidfd().unwrap());
        child.pin().send_signal(libc::SIGSTOP).unwrap();
        wait_until(
            || original_child_is_stopped(pidfd.as_fd()),
            "the pre-exec child never stopped behind its barrier",
        );

        let started = Instant::now();
        let code = if signal_path {
            let signals = SignalState::new();
            signals.observe(libc::SIGTERM);
            match settle_after_signal_with_grace(&mut child, &signals, TERM_GRACE).unwrap() {
                ChildOutcome::Exited(code) => code,
                ChildOutcome::TimedOutRunning => panic!("signal settlement left the child"),
            }
        } else {
            child.terminate_with_grace(TERM_GRACE).unwrap()
        };
        let elapsed = started.elapsed();

        assert_eq!(
            code,
            128 + libc::SIGKILL,
            "signal_path={signal_path}: an unconfirmed child dies by SIGKILL, unresumed"
        );
        assert!(
            elapsed < TERM_GRACE,
            "signal_path={signal_path}: settlement waited {elapsed:?} on an unconfirmed child"
        );
        assert!(child.is_reaped());
    }
}

/// The SIGINT and SIGTERM bits of one `/proc/<pid>/status` signal mask.
fn stop_signal_bits(pid: &str, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("/proc/{pid}/status has no {field}"));
    u64::from_str_radix(mask.trim(), 16).unwrap()
        & ((1 << (libc::SIGINT - 1)) | (1 << (libc::SIGTERM - 1)))
}

/// F-T4-1 hardening: the observer's stop handlers stay the observer's.
/// The fork child restores SIGINT and SIGTERM to the observer's startup
/// dispositions (the default unless ignored at startup, which stays
/// ignored) before it becomes a session leader, so a stop signal ends a
/// pre-exec child instead of being swallowed by an inherited handler.
/// exec resets caught signals anyway, so the command starts with the
/// same dispositions either way.
#[test]
fn the_pre_exec_child_does_not_inherit_the_observer_stop_handlers() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _stop = install_stop_flag().unwrap();
    let both = (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1));
    assert_eq!(
        stop_signal_bits("self", "SigCgt"),
        both,
        "the observer catches both stop signals"
    );
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    wait_for_session_leader(&child);
    let pid = child.pid().to_string();

    assert_eq!(
        stop_signal_bits(&pid, "SigCgt"),
        0,
        "the pre-exec child still runs the observer's stop handlers"
    );
    assert_eq!(stop_signal_bits(&pid, "SigIgn"), 0);
    child.release().unwrap();
    assert_eq!(
        stop_signal_bits(&pid, "SigCgt"),
        0,
        "the command catches a stop signal"
    );
    assert_eq!(
        stop_signal_bits(&pid, "SigIgn"),
        0,
        "the command ignores a stop signal"
    );
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}

#[test]
fn actual_handoff_helpers_preserve_errno_and_retry_without_renewing_deadlines() {
    let mut interrupted_reads = 0;
    let mut interrupted_bytes = [0u8; 4];
    let mut interrupted_used = 0;
    assert!(matches!(
        drain_exec_with(&mut interrupted_bytes, &mut interrupted_used, |_| {
            interrupted_reads += 1;
            if interrupted_reads > 1 {
                panic!("read EINTR retried without returning to the bounded loop");
            }
            Err(io::Error::from_raw_os_error(libc::EINTR))
        })
        .unwrap(),
        ExecDrain::Pending
    ));
    for attempt in 0..3 {
        assert!(matches!(
            drain_exec_with(&mut interrupted_bytes, &mut interrupted_used, |_| Err(
                io::Error::from_raw_os_error(libc::EINTR)
            ),)
            .unwrap(),
            ExecDrain::Pending
        ));
        let polled = poll_handoff_with(
            Instant::now() + Duration::from_secs(1),
            || (attempt == 2).then_some(libc::SIGTERM),
            |_| Ok([libc::POLLIN, 0]),
        );
        if attempt == 2 {
            assert!(matches!(
                polled,
                Err(ExecHandoffError::Cancelled(libc::SIGTERM))
            ));
        } else {
            assert_eq!(polled.unwrap(), [libc::POLLIN, 0]);
        }
    }

    let errno = libc::EACCES.to_ne_bytes();
    let mut reads = std::collections::VecDeque::from([
        Err(io::Error::from_raw_os_error(libc::EINTR)),
        Ok(errno[..2].to_vec()),
        Err(io::Error::from_raw_os_error(libc::EAGAIN)),
        Ok(errno[2..].to_vec()),
    ]);
    let mut bytes = [0u8; 4];
    let mut used = 0;
    let mut read = |buffer: &mut [u8]| match reads.pop_front().unwrap() {
        Ok(data) => {
            buffer[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
        Err(error) => Err(error),
    };
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Pending
    ));
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Pending
    ));
    assert!(matches!(
        drain_exec_with(&mut bytes, &mut used, &mut read).unwrap(),
        ExecDrain::Errno(libc::EACCES)
    ));

    let mut partial = [0u8; 4];
    let mut partial_used = 0;
    let mut reads = std::collections::VecDeque::from([vec![1], Vec::new()]);
    let error = drain_exec_with(&mut partial, &mut partial_used, |buffer| {
        let data = reads.pop_front().unwrap();
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    })
    .unwrap_err();
    assert!(matches!(
        error,
        ExecHandoffError::Io {
            phase: "exec protocol",
            source
        } if source.kind() == io::ErrorKind::UnexpectedEof
    ));

    let mut writes = 0;
    write_release_with(
        Instant::now() + Duration::from_secs(1),
        || None,
        || {
            writes += 1;
            if writes < 3 {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                Ok(1)
            }
        },
    )
    .unwrap();
    assert_eq!(writes, 3);

    let mut polls = 0;
    assert_eq!(
        poll_handoff_with(
            Instant::now() + Duration::from_secs(1),
            || None,
            |_| {
                polls += 1;
                if polls < 3 {
                    Err(io::Error::from_raw_os_error(libc::EINTR))
                } else {
                    Ok([libc::POLLIN, 0])
                }
            },
        )
        .unwrap(),
        [libc::POLLIN, 0]
    );
    assert_eq!(polls, 3);

    let deadline = Instant::now() + Duration::from_millis(2);
    let error = poll_handoff_with(
        deadline,
        || None,
        |_| Err(io::Error::from_raw_os_error(libc::EINTR)),
    )
    .unwrap_err();
    assert!(matches!(error, ExecHandoffError::Deadline));
    // No wall-clock upper bound here: observing the deadline within N ms
    // tests the scheduler, not the helper. Non-renewal is proven by the
    // Deadline variant itself (a renewed deadline would never surface it).

    assert!(matches!(
        write_release_with(
            Instant::now() + Duration::from_secs(1),
            || Some(libc::SIGTERM),
            || panic!("pending cancellation wrote the barrier")
        ),
        Err(ExecHandoffError::Cancelled(libc::SIGTERM))
    ));

    let mut reaps = 0;
    assert_eq!(
        retry_reap_with(Some(Instant::now() + Duration::from_secs(1)), || {
            reaps += 1;
            if reaps < 3 {
                Err(io::Error::from_raw_os_error(libc::EINTR))
            } else {
                Ok(Some(137))
            }
        })
        .unwrap(),
        Some(137)
    );
    assert_eq!(reaps, 3);
    assert_eq!(
        retry_reap_with(Some(Instant::now() + Duration::from_secs(1)), || {
            Err(io::Error::from_raw_os_error(libc::ECHILD))
        })
        .unwrap_err()
        .raw_os_error(),
        Some(libc::ECHILD)
    );
    let reap_deadline = Instant::now() + Duration::from_millis(2);
    assert_eq!(
        retry_reap_with(Some(reap_deadline), || {
            Err(io::Error::from_raw_os_error(libc::EINTR))
        })
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
    // No wall-clock upper bound here either: same scheduler-bound
    // reasoning as above; non-renewal is proven by the TimedOut kind.
}

#[test]
fn exact_exit_races_reap_through_the_original_pidfd() {
    let deadline = Some(Instant::now() + Duration::from_secs(1));
    assert_eq!(
        initial_settlement_probe_with(
            Ok(None),
            Some(Err(io::Error::other("generation changed after exit"))),
            deadline,
            || Ok(Some(23)),
        )
        .unwrap(),
        Some(23)
    );
    assert_eq!(
        initial_signal_forward_with(
            Err(io::Error::other("group vanished before initial signal")),
            deadline,
            || Ok(Some(143)),
        )
        .unwrap(),
        Some(143)
    );

    let unresolved = initial_settlement_probe_with(
        Ok(None),
        Some(Err(io::Error::other("generation still unresolved"))),
        deadline,
        || Ok(None),
    )
    .unwrap_err();
    assert_eq!(unresolved.to_string(), "generation still unresolved");

    let combined = initial_signal_forward_with(
        Err(io::Error::other("initial signal still unresolved")),
        deadline,
        || Err(io::Error::from_raw_os_error(libc::ECHILD)),
    )
    .unwrap_err();
    let rendered = combined.to_string();
    assert!(
        rendered.contains("initial signal still unresolved"),
        "{rendered}"
    );
    assert!(rendered.contains("exact original-child reap"), "{rendered}");
}

#[test]
fn preflight_failure_detaches_before_settlement_and_keeps_every_error() {
    let order = std::sync::Mutex::new(Vec::new());
    let error = combine_preflight_failure_with(
        anyhow!("preflight failed"),
        || {
            order.lock().unwrap().push("detach");
            Err(anyhow!("detach failed"))
        },
        || {
            order.lock().unwrap().push("settle");
            Err(anyhow!("settlement failed"))
        },
    );

    assert_eq!(*order.lock().unwrap(), ["detach", "settle"]);
    let rendered = format!("{error:#}");
    assert!(rendered.contains("preflight failed"), "{rendered}");
    assert!(rendered.contains("detach failed"), "{rendered}");
    assert!(rendered.contains("settlement failed"), "{rendered}");
}

#[test]
fn attach_failure_diagnostics_escape_target_controls() {
    let message = format_attach_failure(3, "p11_hook at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM");
    assert_eq!(
        message,
        r"attach failed (slot 3): p11_hook at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM"
    );
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn total_attach_refusal_summary_escapes_target_controls() {
    let message = format_total_attach_refusal(2, 2, "at /opt/p\u{1b}[2Jevil\r.so: EPERM");
    assert!(message.starts_with("p11scope: 2/2 attach attempts failed"));
    assert!(message.ends_with(r"First underlying error: at /opt/p\u{1b}[2Jevil\r.so: EPERM"));
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn stored_attach_failures_escape_target_controls_like_the_terminal() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let failures = [(
        3u32,
        "p11_return at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM".to_string(),
    )];
    let scheduling =
        SchedulingAccumulator::default().snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    let evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &failures,
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        scheduling,
        None,
        None,
        0,
        None,
    );
    assert_eq!(
        evidence.attach_failures,
        [r"p11_return at /opt/p\u{1b}[2Jevil\r.so+0x10: EPERM".to_string()]
    );
    let stored = &evidence.attach_failures[0];
    assert!(
        !stored.contains('\u{1b}') && !stored.contains('\r'),
        "{stored:?}"
    );
    // The JSON value carries the same escaped form, not raw bytes.
    let value = render::versioned_evidence(&evidence);
    assert_eq!(value["attach_failures"][0].as_str(), Some(stored.as_str()));
}

#[test]
fn forked_child_is_a_session_leader_and_exec_waits_for_the_private_barrier() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn(
        "/bin/sh",
        &["-c", &format!("printf ran > {}", marker.display())],
    );

    wait_for_session_leader(&child);
    std::thread::sleep(Duration::from_millis(10));
    assert!(
        !marker.exists(),
        "the command crossed the private barrier early"
    );
    assert_ne!(child.generation().get(), 0);
    child.pin().probe_signal_authority().unwrap();
    assert!(
        !crate::process::child::is_helper(child.pid(), None),
        "the user's command is no helper of p11scope"
    );

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "ran");
}

#[test]
fn owned_child_execs_with_no_new_privileges() {
    let directory = tempfile::tempdir().unwrap();
    let status = directory.path().join("status");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!("cat /proc/self/status > {}", status.display()),
        ],
    );

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    let status = std::fs::read_to_string(status).unwrap();
    assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
    for capability in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert!(
            status
                .lines()
                .any(|line| line == format!("{capability}:\t0000000000000000")),
            "owned child retained {capability}"
        );
    }
}

#[test]
fn owned_child_identity_is_the_invoking_user_and_never_implicit_root() {
    let nonroot = ChildIdentity::from_ids(
        [1000; 3],
        [1001; 3],
        Some(OsStr::new("not-an-id")),
        Some(OsStr::new("also-not-an-id")),
    )
    .unwrap();
    assert_eq!(
        nonroot,
        SelectedIdentity {
            uid: 1000,
            gid: 1001,
            sudo_drop: false,
        }
    );

    let sudo = ChildIdentity::from_ids(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
    )
    .unwrap();
    assert_eq!(
        sudo,
        SelectedIdentity {
            uid: 1000,
            gid: 1001,
            sudo_drop: true,
        }
    );

    assert!(ChildIdentity::from_ids([0; 3], [0; 3], None, None).is_err());
    assert!(
        ChildIdentity::from_ids(
            [0; 3],
            [0; 3],
            Some(OsStr::new("+1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    assert!(
        ChildIdentity::from_ids(
            [0; 3],
            [0; 3],
            Some(OsStr::new("0")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    for spoofed in ["", "4294967295", " 1000", "1000 "] {
        assert!(
            ChildIdentity::from_ids(
                [0; 3],
                [0; 3],
                Some(OsStr::new(spoofed)),
                Some(OsStr::new("1000")),
            )
            .is_err(),
            "spoofed SUDO_UID {spoofed:?} must be refused"
        );
    }
    assert!(
        ChildIdentity::from_ids(
            [1000; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
    assert!(
        ChildIdentity::from_ids(
            [1000, 0, 0],
            [1000; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
        )
        .is_err()
    );
}

#[test]
fn child_environment_passes_the_user_environment_through_unchanged() {
    // The base passthrough both paths share; the sudo-drop path then
    // replaces only the account-database variables on top of it
    // (apply_env_overrides), so the workload behaves as without p11scope.
    let environment = child_environment([
        (OsString::from("PATH"), OsString::from("/user/bin:/bin")),
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("LANG"), OsString::from("en_US.UTF-8")),
        (
            OsString::from("PKCS11_PROVIDER_MODULE"),
            OsString::from("/usr/lib64/pkcs11/libsofthsm2.so"),
        ),
        (
            OsString::from("XDG_CONFIG_HOME"),
            OsString::from("/home/user/.config"),
        ),
        (OsString::from("TERM"), OsString::from("xterm")),
        (
            OsString::from("SOFTHSM2_CONF"),
            OsString::from("/tmp/softhsm2.conf"),
        ),
    ])
    .unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "PATH=/user/bin:/bin",
            "HOME=/home/user",
            "LANG=en_US.UTF-8",
            "PKCS11_PROVIDER_MODULE=/usr/lib64/pkcs11/libsofthsm2.so",
            "XDG_CONFIG_HOME=/home/user/.config",
            "TERM=xterm",
            "SOFTHSM2_CONF=/tmp/softhsm2.conf",
        ]
    );
}

#[test]
fn child_environment_removes_only_p11scope_controlled_variables() {
    let environment = child_environment([
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (OsString::from("SUDO_GID"), OsString::from("1000")),
        (OsString::from("SUDO_USER"), OsString::from("user")),
        (
            OsString::from("SUDO_COMMAND"),
            OsString::from("/usr/bin/p11scope"),
        ),
        // The whole SUDO_ prefix is controlled, not just the four
        // names above: SUDO_HOME reached a child before this strip.
        (OsString::from("SUDO_HOME"), OsString::from("/root")),
        (OsString::from("SUDO_TTY"), OsString::from("/dev/pts/0")),
        (
            OsString::from("P11SCOPE_LOADER_ENV_SANITIZED"),
            OsString::from("1"),
        ),
        (
            OsString::from("P11SCOPE_TEST_DISCOVERY_PROVIDER"),
            OsString::from("/tmp/x.so"),
        ),
        (OsString::from("NOT_P11SCOPE"), OsString::from("kept")),
        // Near-misses without the underscore stay workload input.
        (OsString::from("SUDOISH"), OsString::from("kept")),
    ])
    .unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        ["HOME=/home/user", "NOT_P11SCOPE=kept", "SUDOISH=kept"]
    );
}

#[test]
fn child_env_removal_notice_names_variables_never_values() {
    assert_eq!(child_env_removal_notice([]), None);
    assert_eq!(
        child_env_removal_notice([
            (OsString::from("HOME"), OsString::from("/home/user")),
            (OsString::from("PATH"), OsString::from("/bin")),
        ]),
        None
    );
    let notice = child_env_removal_notice([
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (OsString::from("HOME"), OsString::from("/home/user")),
        (
            OsString::from("P11SCOPE_LOADER_ENV_SANITIZED"),
            OsString::from("s3cret-value"),
        ),
        (OsString::from("SUDO_COMMAND"), OsString::from("s3cret-cmd")),
    ])
    .unwrap();
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
    assert!(notice.contains("SUDO_UID"), "{notice:?}");
    assert!(notice.contains("SUDO_COMMAND"), "{notice:?}");
    assert!(
        notice.contains("P11SCOPE_LOADER_ENV_SANITIZED"),
        "{notice:?}"
    );
    assert!(!notice.contains("1000"), "{notice:?}");
    assert!(!notice.contains("s3cret"), "{notice:?}");
    assert!(!notice.contains("HOME"), "{notice:?}");
}

#[test]
fn removal_notice_is_absent_without_verbose() {
    // The spawn gate: the same withheld variables that name a notice
    // under -v stay quiet without it, and -v with nothing withheld
    // stays quiet too.
    let variables = || {
        [
            (OsString::from("SUDO_UID"), OsString::from("1000")),
            (OsString::from("HOME"), OsString::from("/home/user")),
        ]
    };
    assert!(verbose_removal_notice(false, variables()).is_none());
    let notice = verbose_removal_notice(true, variables()).unwrap();
    assert!(notice.contains("SUDO_UID"), "{notice:?}");
    assert!(verbose_removal_notice(true, []).is_none());
}

fn fake_passwd(
    name: &str,
    home: &str,
    shell: &str,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> PasswdRecord {
    PasswdRecord {
        name: OsString::from(name),
        home: OsString::from(home),
        shell: OsString::from(shell),
        uid,
        gid,
    }
}

#[test]
fn sudo_drop_restores_the_invokers_groups_home_and_runtime_dir() {
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1000);
            Some(fake_passwd(
                "testuser",
                "/home/testuser",
                "/bin/bash",
                1000,
                1001,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("the sudo path resolves by uid, never by name");
        },
        grouplist: &|user: &OsStr, gid: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            assert_eq!(user, OsStr::new("testuser"));
            assert_eq!(gid, 1001);
            Some(vec![27, 1001, 27, 44])
        },
        dir_owner: &|path: &Path| -> Option<(bool, libc::uid_t)> {
            assert_eq!(path, Path::new("/run/user/1000"));
            Some((true, 1000))
        },
    };
    let identity = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1000);
    assert_eq!(identity.gid, 1001);
    let restored = identity
        .sudo_drop
        .as_ref()
        .expect("sudo selects the drop path");
    assert_eq!(restored.user, OsString::from("testuser"));
    assert_eq!(restored.groups, vec![27, 44, 1001]);
    assert_eq!(
        restored.xdg_runtime_dir.as_deref(),
        Some(OsStr::new("/run/user/1000"))
    );
}

#[test]
fn sudo_drop_without_sudo_touches_no_account_database() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("non-sudo run must not read passwd");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("non-sudo run must not read passwd");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("non-sudo run must not read groups");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("non-sudo run must not stat the runtime dir");
        },
    };
    let identity = ChildIdentity::for_invoker_with(
        [1000; 3],
        [1001; 3],
        Some(OsStr::new("not-an-id")),
        Some(OsStr::new("also-not-an-id")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1000);
    assert_eq!(identity.gid, 1001);
    assert_eq!(identity.sudo_drop, None);
}
