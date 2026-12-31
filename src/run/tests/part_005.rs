
/// Forks, installs a one-rule seccomp filter failing `close_range` with
/// `refuse_errno` in the child, and runs the closer over low
/// descriptors. The child exits 0 on every reported path; install
/// failures are data, so the caller can skip when the kernel cannot
/// install filters (ENOSYS/EPERM) and fail otherwise.
fn closer_with_refused_close_range(refuse_errno: i32) -> RefusedCloseOutcome {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let unrelated: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let trailing = File::open("/dev/null").unwrap();
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    let sample = vec![
        null.as_raw_fd(),
        unrelated[0].as_raw_fd(),
        trailing.as_raw_fd(),
    ];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            // Classic BPF: A is the syscall number (seccomp_data.nr at
            // offset 0); refuse close_range, allow everything else.
            let mut filter = [
                libc::sock_filter {
                    code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_close_range as u32,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO | refuse_errno as u32,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // Short-circuit: when either call fails, errno still names
            // that call (no syscall runs between it and the read).
            let prctl_ok =
                libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
            let seccomp_ok = prctl_ok
                && libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &program,
                ) == 0;
            let install_errno = if prctl_ok && seccomp_ok {
                0
            } else {
                last_errno()
            };
            // The report fits the whole scan range (2 header slots plus
            // every number 3..8192), so a crowded inherited table cannot
            // truncate the listing and frame a live descriptor as closed.
            const SCAN_FIRST: i32 = 3;
            const SCAN_END: i32 = 8192;
            let mut report = [0i32; 2 + (SCAN_END - SCAN_FIRST) as usize];
            report[0] = install_errno;
            let mut used = 2;
            if install_errno == 0 {
                // SAFETY: as above; every descriptor named here is live
                // or probed.
                report[1] = match close_inherited_descriptors(keep, true) {
                    Ok(()) => 0,
                    Err(errno) => errno,
                };
                for fd in SCAN_FIRST..SCAN_END {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && used < report.len() {
                        report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                        used += 1;
                    }
                }
            } else {
                report[1] = -1;
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(0);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "refused-close_range child failed: status {status:#x}"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    assert!(
        report.len() >= 2,
        "the child reports install and closer errnos first"
    );
    let left = report[2..]
        .iter()
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, unrelated, trailing));
    RefusedCloseOutcome {
        install: report[0],
        closer: report[1],
        left,
        expected,
        sample,
    }
}

/// Returns false (after noting why) when the seccomp filter cannot be
/// installed here, so the refused-close_range tests skip instead of
/// failing where the kernel forbids them. The note goes to the real
/// stderr, not through `eprintln!`, which libtest captures and shows
/// only for failing tests: a skipped test passes, so a captured note
/// would hide that its coverage never ran.
fn close_range_refusal_available(install_errno: i32) -> bool {
    if install_errno == 0 {
        return true;
    }
    if install_errno == libc::ENOSYS || install_errno == libc::EPERM {
        let note = format!(
            "SKIPPED run::tests close_range refusal: this kernel cannot install the seccomp filter: {}\n",
            io::Error::from_raw_os_error(install_errno)
        );
        // Best effort: a failed note must not fail the skip itself.
        let _ = std::io::Write::write_all(&mut std::io::stderr(), note.as_bytes());
        return false;
    }
    panic!(
        "installing the close_range refusal filter failed: {}",
        io::Error::from_raw_os_error(install_errno)
    );
}

/// ENOSYS (pre-5.9) and EPERM (a seccomp denial) both engage the
/// fallback: the keep set still survives exactly, close-on-exec.
#[test]
fn the_fallback_engages_when_close_range_is_refused() {
    for refuse_errno in [libc::EPERM, libc::ENOSYS] {
        let outcome = closer_with_refused_close_range(refuse_errno);
        if !close_range_refusal_available(outcome.install) {
            return;
        }
        assert_eq!(outcome.closer, 0, "refuse errno {refuse_errno}");
        assert_eq!(
            outcome.left,
            outcome
                .expected
                .iter()
                .map(|fd| (*fd, true))
                .collect::<Vec<_>>(),
            "refuse errno {refuse_errno}"
        );
    }
}

/// Any other close_range failure is a real error, not a fallback: the
/// closer reports it and closes nothing.
#[test]
fn a_close_range_failure_other_than_enosys_or_eperm_is_an_error() {
    let outcome = closer_with_refused_close_range(libc::EINVAL);
    if !close_range_refusal_available(outcome.install) {
        return;
    }
    assert_eq!(outcome.closer, libc::EINVAL);
    for fd in outcome.sample {
        assert!(
            outcome.left.iter().any(|(open, _)| *open == fd),
            "fd {fd} was closed without the fallback: {:?}",
            outcome.left
        );
    }
}

/// The same negative arm under a crowded inherited table: hosted
/// runners hand the test dozens of descriptors, so the child report
/// must fit the whole scan range and still show every sample number.
#[test]
fn a_close_range_error_closes_nothing_under_a_crowded_table() {
    let _crowd: Vec<File> = (0..128).map(|_| File::open("/dev/null").unwrap()).collect();
    let outcome = closer_with_refused_close_range(libc::EINVAL);
    if !close_range_refusal_available(outcome.install) {
        return;
    }
    assert_eq!(outcome.closer, libc::EINVAL);
    for fd in outcome.sample {
        assert!(
            outcome.left.iter().any(|(open, _)| *open == fd),
            "fd {fd} was closed without the fallback: {:?}",
            outcome.left
        );
    }
}

/// The pre-exec child keeps exactly its two handoff pipe ends and the
/// launch file; every other inherited descriptor is closed before it
/// waits, and the command itself still starts with stdio only.
#[test]
fn an_unreleased_child_holds_only_its_handoff_descriptors() {
    let directory = tempfile::tempdir().unwrap();
    let listing = directory.path().join("fds");
    let (reader, writer) = super::pipe_pair().unwrap();
    let script = format!(
        "n=3; while [ $n -lt 1024 ]; do \
               if [ -e /proc/$$/fd/$n ]; then printf '%s ' $n >> {0}; fi; \
               n=$((n+1)); done; printf end >> {0}",
        listing.display()
    );
    let mut child = spawn("/bin/sh", &["-c", &script]);
    wait_for_session_leader(&child);

    let held = open_descriptors_above_stdio(child.pid());
    assert_eq!(held.len(), 3, "pre-exec child holds {held:?}");
    let unrelated = std::fs::read_link(format!("/proc/self/fd/{}", reader.as_raw_fd())).unwrap();
    assert!(
        held.iter().all(|(_, target)| *target != unrelated),
        "pre-exec child holds the unrelated pipe: {held:?}"
    );
    assert_eq!(
        held.iter()
            .filter(|(_, target)| target.to_string_lossy().starts_with("pipe:["))
            .count(),
        2,
        "pre-exec child keeps exactly its two handoff pipe ends: {held:?}"
    );
    // The unreleased child does not hold the unrelated pipe's write end.
    // A concurrent test's fork may hold it for the instant before its
    // own close, so wait a generous bound; the old close-on-exec-only
    // child held it until its release, which never comes here.
    drop(writer);
    let mut pollfd = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pollfd is one live entry for this call.
    assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5_000) }, 1);
    assert_ne!(pollfd.revents & libc::POLLHUP, 0, "write end still held");

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert_eq!(std::fs::read_to_string(&listing).unwrap(), "end");
}

#[test]
fn exec_errno_exit_status_and_signal_status_are_exact() {
    assert_eq!(
        OwnedChild::spawn("/definitely/missing/p11scope-task7".into(), Vec::new())
            .err()
            .expect("missing executable must be refused before fork")
            .raw_os_error(),
        Some(libc::ENOENT)
    );

    let mut normal = spawn("/bin/sh", &["-c", "exit 23"]);
    normal.release().unwrap();
    assert_eq!(
        normal.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(23)
    );

    let mut signalled = spawn("/bin/sh", &["-c", "kill -TERM $$"]);
    signalled.release().unwrap();
    assert_eq!(
        signalled.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

#[test]
fn release_clocks_the_barrier_instant_for_prearm_proofs() {
    // The barrier-release bound for the pre-arm exactness proof: `None`
    // behind the barrier, a comparable monotonic instant after.
    let mut child = spawn("/bin/true", &[]);
    assert_eq!(child.release_ns(), None);
    child.release().unwrap();
    let release = child
        .release_ns()
        .expect("a proven release clocks its instant");
    let later = crate::attach::monotonic_ns().expect("monotonic clock reads");
    assert!(
        release <= later,
        "release {release} precedes a later read {later}"
    );
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_launch_errors_preserve_the_elf_reason() {
    let directory = tempfile::tempdir().unwrap();
    let x32 = [
        0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 62, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 52, 0, 32, 0, 0, 0, 40, 0, 0, 0, 0, 0,
    ];
    // Scripts spawn (pinned separately); only what is neither ELF
    // nor script refuses here, with the ELF reason intact.
    for (name, bytes) in [
        ("x32", x32.as_slice()),
        ("malformed-elf", b"\x7fELF".as_slice()),
        ("blob", b"not an executable\n".as_slice()),
    ] {
        let command = directory.path().join(name);
        std::fs::write(&command, bytes).unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reason = ElfSnapshot::read(&File::open(&command).unwrap()).unwrap_err();
        if name == "x32" {
            assert!(reason.contains("x32"), "{reason}");
        }

        let error = OwnedChild::spawn(command.into_os_string(), Vec::new())
            .err()
            .expect("unsupported executable must be refused before fork");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(&reason), "{name}: {error}");
        assert!(
            error
                .to_string()
                .contains("must be an ELF executable or a #! script"),
            "{name}: {error}"
        );
    }
}

/// A `#!` console-script entry point (the `pkcs11-check` shape:
/// executable, no extension) spawns like any program: the kernel
/// handles the shebang and the observer never rewrites the launch
/// through an interpreter.
#[test]
fn owned_child_spawns_a_console_script_like_any_program() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("probe-tool");
    std::fs::write(&command, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.into_os_string(), Vec::new())
        .expect("a console script must spawn like any program");
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

/// The fail-fast name check accepts a console script: it refuses
/// only what cannot run (a snap wrapper keeps its own refusal).
#[test]
fn runnable_check_accepts_a_console_script() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("probe-tool");
    std::fs::write(&script, "#!/bin/sh\necho hello\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    check_owned_target_runnable(script.as_os_str(), &[], None)
        .expect("a console script must pass the name check");
}

/// A script swapped between the observer's check and exec is
/// refused at the barrier: the child re-verifies the path still
/// names the pinned file and runs nothing unchecked.
#[test]
fn swapped_script_is_refused_at_exec_instead_of_running_unchecked() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("probe-tool");
    std::fs::write(&command, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new())
        .expect("a console script must spawn like any program");
    // Swap the path behind the pinned descriptor while the barrier
    // holds the child: the release must refuse, never exec either file.
    let replacement = directory.path().join("replacement");
    std::fs::write(&replacement, "#!/bin/sh\nexit 3\n").unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&replacement, &command).unwrap();
    let failure = child.release().unwrap_err();
    let ExecHandoffError::Io { phase, source } = &failure else {
        panic!("a swapped script must fail identity, not exec: {failure}");
    };
    assert_eq!(*phase, "script identity");
    assert!(
        source
            .to_string()
            .contains("the script changed between the observer's check and exec"),
        "{failure}"
    );
}

/// The barrier identity check matches the unchanged path and
/// mismatches a replacement or an in-place rewrite. A path the child
/// cannot stat reports its real errno (as execve would), never a
/// claimed script change.
#[test]
fn launch_path_check_detects_replacement_rewrite_and_removal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    let file = File::open(&path).unwrap();
    // Like the production parent: a raw `stat` stamp, like-for-like
    // with the pre-exec check, which cannot name a birth.
    let opened = {
        use std::os::unix::io::AsRawFd as _;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
        Stamp::of_stat(&stat)
    };
    let current = CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str())).unwrap();
    assert_eq!(launch_path_check(&current, opened), None);
    // An in-place rewrite with a new size mismatches.
    std::fs::write(&path, "#!/bin/sh\nexit 0\n# padding line\n").unwrap();
    assert_eq!(
        launch_path_check(&current, opened),
        Some(SCRIPT_IDENTITY_MISMATCH)
    );
    // A replacement (new inode) mismatches.
    let swap = dir.path().join("swap");
    std::fs::write(&swap, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::rename(&swap, &path).unwrap();
    assert_eq!(
        launch_path_check(&current, opened),
        Some(SCRIPT_IDENTITY_MISMATCH)
    );
    // A removal reports the stat errno, not a script change.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(launch_path_check(&current, opened), Some(libc::ENOENT));
}

#[test]
fn release_error_defers_settlement_for_owned_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("command");
    // Waited-child copy: this test execs `command`, and an in-process
    // copy would hold it open for writing across concurrent forks.
    copy_executable_via_waited_child(std::path::Path::new("/bin/true"), &command);
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new()).unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o000)).unwrap();

    let failure = child.release().unwrap_err();
    let ExecHandoffError::Exec(failure) = failure else {
        panic!("actual exec failure was misclassified: {failure}");
    };
    assert_eq!(failure.errno, libc::EACCES);
    assert_eq!(failure.exit_code, 127);
    assert!(
        !child.is_reaped(),
        "run-owned release errors must wait for coordinator cleanup before settlement"
    );
}

#[test]
fn duration_handoff_stays_pending_until_finalization_commits_it() {
    let mut child = spawn("/bin/sleep", &["10"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    let outcome = stage_handoff(&mut Some(child), &mut pending).unwrap();
    assert_eq!(outcome, ChildOutcome::TimedOutRunning);
    assert!(pending.is_some());
    assert!(!pending.as_ref().unwrap().handed_off);

    commit_handoff(&mut pending).unwrap();
    assert!(pending.is_none());
    unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
}

/// Settles one observer-side end over a live released child with no
/// operator stop: the child must be handed back running, never killed.
/// Shared by the Error and LimitReached ends, which take one branch.
fn assert_observer_end_hands_off_live_child(end: CaptureEnd) {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = Some(999);
    let mut requested_kill = true;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        end,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None, "{end:?} must not report a status");
    assert!(still_running, "{end:?} must hand back the live child");
    assert!(!requested_kill, "{end:?} must not mark a requested kill");
    drop(retained);
    drop(pending);
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "{end:?} killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

#[test]
fn capture_error_hands_off_the_live_child_instead_of_killing_it() {
    assert_observer_end_hands_off_live_child(CaptureEnd::Error);
}

#[test]
fn limit_reached_hands_off_the_live_child_instead_of_killing_it() {
    assert_observer_end_hands_off_live_child(CaptureEnd::LimitReached);
}

/// A staged child that is still live at commit is handed back running:
/// nothing stays staged and the run reports no status.
#[test]
fn staged_handoff_commit_hands_back_the_live_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut exit_code = Some(999);
    let mut still_running = false;
    let note = commit_staged_observer_handoff(
        &mut pending,
        CaptureEnd::LimitReached,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(
        note,
        Some(format_observer_end_handoff_note(
            CaptureEnd::LimitReached,
            pid
        ))
    );
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the staged commit killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A staged child that exits before the commit keeps its natural exit:
/// the commit reaps it and clears the staging, so the outer commit
/// sees no spent owner to refuse.
#[test]
fn staged_handoff_commit_race_reaps_the_exit_and_clears_pending() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    let mut exit_code = None;
    let mut still_running = true;
    let note = commit_staged_observer_handoff(
        &mut pending,
        CaptureEnd::LimitReached,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(note, None);
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(
        pending.is_none(),
        "a reaped child left staged fails the outer handoff commit"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the raced exit was not reaped"
    );
}

/// A staged duration handoff whose child is still live at the outer
/// commit is handed back running: the stored note stays for the
/// terminal print and the run reports no status.
#[test]
fn staged_duration_commit_hands_back_the_live_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    // Dirty sentinels, like the observer twin: the live arm must
    // write the disposition itself, so these asserts prove the
    // write instead of passing on settlement-time values.
    let mut exit_code = Some(999);
    let mut still_running = false;
    commit_staged_duration_handoff(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(handoff_note, Some(format_handoff_note(pid)));
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the duration commit killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A staged duration handoff whose child exits after the report
/// sealed keeps the sealed handed-back disposition: the outer commit
/// reaps the zombie but records nothing over the sealed claim, so
/// the report and the exit agree. The raced exit is named with its
/// status for the terminal print instead of the live-handoff note.
#[test]
fn staged_duration_commit_after_the_seal_keeps_the_handed_back_claim() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = None;
    let mut still_running = true;
    // The seal: exactly what the terminal evidence_for reads from
    // this staging (`child_still_running`, `handoff_child_pid`).
    let sealed_still_running = still_running;
    let sealed_handoff_pid = still_running.then_some(pid);
    assert!(sealed_still_running);
    assert_eq!(sealed_handoff_pid, Some(pid));
    // The hook: the observed program exits after the seal, before
    // the outer commit.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    commit_staged_duration_handoff(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(
        exit_code, None,
        "a post-seal exit must not be recorded over the sealed handed-back claim"
    );
    assert_eq!(
        still_running, sealed_still_running,
        "the report and the exit disagree on the handed-back child"
    );
    assert_eq!(still_running.then_some(pid), sealed_handoff_pid);
    assert!(retained.is_none());
    assert!(pending.is_none());
    let expected_note = format!(
        "p11scope: duration expired without --kill-on-timeout; child pid {pid} \
             exited during hand-back with status {} (the report already written lists it as handed back)",
        128 + libc::SIGKILL
    );
    assert_eq!(
        handoff_note.as_deref(),
        Some(expected_note.as_str()),
        "a post-seal exit must be named with its status, not as a live handoff"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the raced exit was not reaped"
    );
}

/// A staged duration handoff whose child already exited is reaped
/// before the seal: the refresh records its natural status and
/// clears the staging, so the sealed report and the exit agree.
#[test]
fn staged_handoff_refresh_before_the_seal_reaps_an_exited_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never reached its exit state",
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = None;
    let mut still_running = true;
    reap_exited_staged_handoff_before_seal(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    );
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(pending.is_none());
    assert_eq!(
        handoff_note, None,
        "a reaped child must not keep a live-handoff note"
    );
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD),
        "the pre-seal exit was not reaped"
    );
}

/// A staged duration handoff whose child is still live at the seal
/// is untouched by the refresh: it stays staged with its stored
/// note for the outer commit. Dirty sentinels prove the refresh
/// writes nothing on the live path.
#[test]
fn staged_handoff_refresh_before_the_seal_leaves_a_live_child_staged() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut retained = Some(child);
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut retained, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    let mut handoff_note = Some(format_handoff_note(pid));
    let mut exit_code = Some(999);
    let mut still_running = false;
    reap_exited_staged_handoff_before_seal(
        &mut pending,
        &mut handoff_note,
        &mut exit_code,
        &mut still_running,
    );
    assert_eq!(exit_code, Some(999));
    assert!(!still_running);
    assert!(retained.is_none());
    assert!(pending.is_some(), "a live child must stay staged");
    assert_eq!(handoff_note, Some(format_handoff_note(pid)));
    // Still our unreaped child, so kill(pid, 0) proves the refresh
    // left it alone.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "the pre-seal refresh killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}
