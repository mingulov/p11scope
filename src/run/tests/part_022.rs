
/// One isolated fidelity observer (G7): `phase` 1 plays an observer
/// started with every stop signal ignored, `phase` 2 one started
/// normally. Panic-free by construction like
/// `sigkill_probe_intermediate`: this runs in a fork child that shares
/// the test binary's address space, so every failure writes one
/// diagnostic line and exits with a distinct code instead of unwinding
/// into the harness. Exit 0 with the `OK` line on success; 11-19 fail
/// phase 1, 21-29 phase 2.
fn isolated_fidelity_observer(writer: File, sleeper: &Path, phase: u8) -> ! {
    use std::os::fd::AsRawFd as _;

    let fd = writer.as_raw_fd();
    let exit = |code: i32| -> ! {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(code) };
    };
    let fail = |code: i32, message: String| -> ! {
        observer_write(fd, message.as_bytes());
        exit(code);
    };
    // Each phase runs in its own fork child, which installs exactly
    // once: a caught disposition at entry means the test binary's
    // registry already owns that signal (only `signal_hook` installs
    // caught handlers in the test binary), so this child's install is
    // an OS no-op there by registry design and the shim below stands
    // in. Otherwise the install must take visibly — that strict check
    // is what would catch an install regression.
    let entry_caught = |signal: libc::c_int| {
        try_signal_disposition(signal)
            .is_some_and(|disposition| disposition != libc::SIG_DFL && disposition != libc::SIG_IGN)
    };
    let inherited = [
        entry_caught(libc::SIGINT),
        entry_caught(libc::SIGTERM),
        entry_caught(libc::SIGHUP),
    ];
    let stop_bits =
        (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1)) | (1u64 << (libc::SIGHUP - 1));
    // Phase setup: the startup dispositions to capture, and whether the
    // spawned child must restore them ignored (phase 1) or all-default
    // (phase 2).
    let ignored = phase == 1;
    let (setup, base) = if ignored {
        (libc::SIG_IGN, 10)
    } else {
        (libc::SIG_DFL, 20)
    };
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        if !try_set_disposition(signal, setup) {
            fail(
                base + 1,
                format!("phase{phase}: cannot set signal {signal}\n"),
            );
        }
    }
    capture_startup_signal_dispositions();
    if install_stop_flag().is_err() {
        fail(
            base + 2,
            format!("phase{phase}: installing the stop flag failed\n"),
        );
    }
    // The test's premise: current dispositions at spawn differ from the
    // captured startup state (caught vs ignored in phase 1, caught vs
    // default in phase 2), so the spawn below tells restoring the
    // capture from rereading current state. HUP in phase 1 is the
    // exception the install guarantees: it always skips an ignore.
    let mut shimmed = Vec::new();
    for (index, signal) in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
        .into_iter()
        .enumerate()
    {
        if ignored && signal == libc::SIGHUP {
            if try_signal_disposition(signal) != Some(libc::SIG_IGN) {
                fail(
                    base + 3,
                    format!("phase{phase}: the install replaced the HUP ignore\n"),
                );
            }
            continue;
        }
        if !inherited[index] {
            let current = try_signal_disposition(signal);
            let caught = current.is_some_and(|disposition| {
                disposition != libc::SIG_DFL && disposition != libc::SIG_IGN
            });
            if !caught {
                fail(
                    base + 3,
                    format!("phase{phase}: premise broken for signal {signal}: {current:?}\n"),
                );
            }
        } else if !pin_caught_shim(signal) {
            fail(
                base + 3,
                format!("phase{phase}: cannot shim signal {signal}\n"),
            );
        } else {
            shimmed.push(signal.to_string());
        }
    }
    if !shimmed.is_empty() {
        observer_write(
            fd,
            format!(
                "phase{phase}: shimmed signals {} (test binary owns them)\n",
                shimmed.join(",")
            )
            .as_bytes(),
        );
    }
    let mut child = match OwnedChild::spawn(OsString::from(sleeper.as_os_str()), Vec::new()) {
        Ok(child) => child,
        Err(error) => fail(base + 4, format!("phase{phase}: spawn failed: {error}\n")),
    };
    if !try_wait_for_session_leader(child.pid()) {
        fail(
            base + 5,
            format!("phase{phase}: the pre-exec child never led its session\n"),
        );
    }
    // Pre-exec the child has restored the capture but not exec'd: the
    // stop bits are ignored (phase 1) or clear (phase 2), and no stop
    // handler may be caught in either phase.
    let pre_ign = try_signal_mask(child.pid(), "SigIgn");
    let pre_cgt = try_signal_mask(child.pid(), "SigCgt");
    let pre_ok = match (pre_ign, pre_cgt) {
        (Some(ign), Some(cgt)) if cgt & stop_bits == 0 => {
            if ignored {
                ign & stop_bits == stop_bits
            } else {
                ign & stop_bits == 0
            }
        }
        _ => false,
    };
    if !pre_ok {
        fail(
            base + 6,
            format!("phase{phase}: pre-exec SigIgn={pre_ign:?} SigCgt={pre_cgt:?}\n"),
        );
    }
    if child.release().is_err() {
        fail(
            base + 7,
            format!("phase{phase}: releasing the child failed\n"),
        );
    }
    let post_ign = try_signal_mask(child.pid(), "SigIgn");
    let post_cgt = try_signal_mask(child.pid(), "SigCgt");
    let post_ok = match (post_ign, post_cgt) {
        (Some(ign), Some(cgt)) if cgt & stop_bits == 0 => {
            if ignored {
                ign & stop_bits == stop_bits
            } else {
                ign & stop_bits == 0
            }
        }
        _ => false,
    };
    if !post_ok {
        fail(
            base + 8,
            format!("phase{phase}: post-exec SigIgn={post_ign:?} SigCgt={post_cgt:?}\n"),
        );
    }
    if ignored {
        // This sleeper ignores SIGTERM by design under test: SIGKILL it
        // rather than burning the 5 s SIGTERM grace in cleanup.
        if child.pin().send_signal(libc::SIGKILL).is_err() || child.terminate_and_reap().is_err() {
            fail(
                base + 9,
                format!("phase{phase}: reaping the child failed\n"),
            );
        }
        observer_write(
            fd,
            b"OK phase1: ignored stops restored pre-exec and post-exec\n",
        );
    } else {
        if child.terminate_and_reap().is_err() {
            fail(
                base + 9,
                format!("phase{phase}: reaping the child failed\n"),
            );
        }
        observer_write(
            fd,
            b"OK phase2: normal dispositions all clear pre-exec and post-exec\n",
        );
    }
    exit(0)
}

/// G7: the owned command restores the captured startup ignores through
/// the stop-flag install. The in-process fidelity test omits the install
/// and never sets SIGTERM-ignore, so it cannot distinguish restoring
/// captured startup state from rereading unchanged current dispositions.
/// One fork child per phase plays the observer in isolation — ignored
/// stops (phase 1) or normal dispositions (phase 2), capture, install,
/// spawn — while this process only reaps and reports, so the test
/// binary's dispositions and the `signal_hook` registry are never
/// disturbed (pinned by the unchanged-disposition assertions).
#[test]
fn owned_command_restores_captured_ignores_through_the_stop_flag_install() {
    use std::io::Read as _;

    let _signal_guard = ActualSignalTestGuard::hold();
    let own_before = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut reports = String::new();
    for phase in [1u8, 2u8] {
        let (mut reader, writer) = pipe_pair();
        // SAFETY: fork in a test thread holding the signal-test mutex,
        // so no other thread is inside the `signal_hook` registry the
        // child re-registers with; the child never touches a
        // test-harness lock and exits via _exit on every path.
        let observer = unsafe { libc::fork() };
        assert!(observer >= 0, "forking the isolated observer");
        if observer == 0 {
            drop(reader);
            close_inherited_in_test_fork(&writer);
            isolated_fidelity_observer(writer, &sleeper, phase);
        }
        drop(writer);
        // Bounded reap: a wedged observer fails the test instead of
        // hanging the suite.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            let mut status = 0;
            // SAFETY: observer names the direct fork child; status is a
            // live out-param; WNOWAIT-free WNOHANG only polls.
            let waited = unsafe { libc::waitpid(observer, &mut status, libc::WNOHANG) };
            assert!(
                waited >= 0,
                "reaping the isolated observer: {}",
                io::Error::last_os_error()
            );
            if waited == observer {
                break status;
            }
            if Instant::now() >= deadline {
                // SAFETY: signaling the exact observer only, then reaping it.
                unsafe {
                    libc::kill(observer, libc::SIGKILL);
                }
                reap_blocking(observer);
                panic!("the isolated observer wedged; SIGKILLed after 60 s");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut report = Vec::new();
        reader
            .read_to_end(&mut report)
            .expect("reading the observer report");
        let report = String::from_utf8_lossy(&report);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the phase{phase} observer failed with status {status:#x}: {report}"
        );
        reports.push_str(&report);
    }
    assert!(
        reports.contains("OK phase1") && reports.contains("OK phase2"),
        "the isolated observers exited 0 without both phase reports: {reports:?}"
    );
    let own_after = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    assert_eq!(
        own_after, own_before,
        "the isolated observers disturbed the test binary's dispositions"
    );
}

/// Env plumbing for the fresh-registry G7 pin (C2): the parent test
/// below re-execs the test binary with the observer entry filter plus
/// these variables, one run per phase.
const G7_OBSERVER_PHASE_ENV: &str = "P11SCOPE_G7_OBSERVER_PHASE";
const G7_SLEEPER_ENV: &str = "P11SCOPE_G7_SLEEPER";

/// Hidden entry point for the fresh-registry observer (C2): a no-op
/// pass in the normal suite, and one isolated observer run — the shared
/// `isolated_fidelity_observer` flow — when the parent test below
/// re-execs this binary with `P11SCOPE_G7_OBSERVER_PHASE` set. The
/// re-exec is the pin: the new process starts with an empty
/// `signal_hook` registry no suite order can pollute, so the install
/// always takes visibly and a recapture-after-registration regression
/// misreads caught dispositions here in every order. The inherited OS
/// dispositions are reset first so the observer takes its strict path
/// (no shim); the observer itself still sets every phase disposition.
#[test]
fn g7_fresh_registry_observer_entry() {
    use std::io::Read as _;

    let Ok(phase_text) = std::env::var(G7_OBSERVER_PHASE_ENV) else {
        return;
    };
    let phase: u8 = phase_text
        .parse()
        .expect("P11SCOPE_G7_OBSERVER_PHASE names phase 1 or 2");
    assert!(
        phase == 1 || phase == 2,
        "P11SCOPE_G7_OBSERVER_PHASE names phase 1 or 2, got {phase_text:?}"
    );
    let sleeper =
        std::env::var(G7_SLEEPER_ENV).expect("P11SCOPE_G7_SLEEPER names the sleeper binary");
    let _signal_guard = ActualSignalTestGuard::hold();
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        set_disposition(signal, libc::SIG_DFL);
    }
    let (mut reader, writer) = pipe_pair();
    // SAFETY: fork in a process running only this test, holding the
    // signal-test mutex; the child never touches a harness lock and
    // exits via _exit on every path.
    let observer = unsafe { libc::fork() };
    assert!(observer >= 0, "forking the fresh-registry observer");
    if observer == 0 {
        drop(reader);
        close_inherited_in_test_fork(&writer);
        isolated_fidelity_observer(writer, std::path::Path::new(&sleeper), phase);
    }
    drop(writer);
    // Blocking reap: the parent bounds THIS process (60 s, then kill),
    // so a wedged grandchild still fails the suite instead of hanging
    // it — one bound, at the outermost layer.
    let mut status = 0;
    // SAFETY: observer names the direct fork child; status is a live
    // out-param.
    let waited = unsafe { libc::waitpid(observer, &mut status, 0) };
    assert_eq!(waited, observer, "reaping the fresh-registry observer");
    let mut report = Vec::new();
    reader
        .read_to_end(&mut report)
        .expect("reading the observer report");
    let report = String::from_utf8_lossy(&report);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the phase{phase} observer failed with status {status:#x}: {report}"
    );
    assert!(
        report.contains("OK phase"),
        "the phase{phase} observer exited 0 without its phase report: {report:?}"
    );
    println!("FRESH-REGISTRY OK phase{phase}: {}", report.trim());
}

/// C2: install-through-capture pinned in a fresh registry. The
/// fork-child G7 test above cannot pin this in a polluted suite order:
/// when the test binary already owns the signals, the child's install
/// is an OS no-op against the inherited registry, so a regression that
/// recaptures startup dispositions after registration still reads the
/// IGN dispositions the test set and passes. This test instead re-execs
/// the test binary once per phase — capture, install, spawn, both mask
/// windows — in a process whose registry is empty by construction, and
/// the strict "1 passed" assertion proves each run executed exactly the
/// observer entry (a filter collision would run extra tests and fail
/// loudly rather than silently pollute the registry).
#[test]
fn install_through_capture_pins_in_a_fresh_registry() {
    use std::process::Stdio;

    let _signal_guard = ActualSignalTestGuard::hold();
    let own_before = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let test_binary = std::env::current_exe().expect("locating the test binary");
    for phase in [1u8, 2u8] {
        let mut child = std::process::Command::new(&test_binary)
            .arg("--nocapture")
            .arg("g7_fresh_registry_observer_entry")
            .env(G7_OBSERVER_PHASE_ENV, phase.to_string())
            .env(G7_SLEEPER_ENV, &sleeper)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .expect("spawning the fresh-registry observer run");
        // Bounded wait mirroring the fork-child reap: a wedged run
        // fails the test instead of hanging the suite.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().expect("polling the observer run") {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().expect("killing the wedged observer run");
                child.wait().expect("reaping the wedged observer run");
                panic!("the phase{phase} observer run wedged; SIGKILLed after 60 s");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let output = child.wait_with_output().expect("reading the observer run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            status.success(),
            "the phase{phase} observer run failed with status {status}: {stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "the phase{phase} run must execute exactly the observer entry: {stdout}\n{stderr}"
        );
        assert!(
            stdout.contains(&format!("FRESH-REGISTRY OK phase{phase}")),
            "the phase{phase} run exited 0 without its observer report: {stdout}\n{stderr}"
        );
    }
    let own_after = [
        signal_disposition(libc::SIGINT),
        signal_disposition(libc::SIGTERM),
        signal_disposition(libc::SIGHUP),
    ];
    assert_eq!(
        own_after, own_before,
        "the fresh-registry observer runs disturbed the test binary's dispositions"
    );
}

/// The fork child drops the observer's hangup handler before it becomes
/// a session leader: until it execs it must neither run the handler nor
/// swallow a hangup meant to end it. The command then starts with
/// SIGHUP at its default, like every other stop signal.
#[test]
fn the_pre_exec_child_does_not_inherit_the_observer_hangup_handler() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // As in the hangup stop test: reset only an ignore, never disarm
    // an already-installed handler behind the registry's back.
    if signal_disposition(libc::SIGHUP) == libc::SIG_IGN {
        set_disposition(libc::SIGHUP, libc::SIG_DFL);
    }
    let _stop = install_stop_flag().unwrap();
    let caught = signal_disposition(libc::SIGHUP);
    assert!(
        caught != libc::SIG_DFL && caught != libc::SIG_IGN,
        "the observer must catch SIGHUP for this fixture"
    );
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let mut child = spawn(sleeper.to_str().unwrap(), &[]);
    wait_for_session_leader(&child);
    let pid = child.pid().to_string();
    assert_eq!(
        signal_mask(&pid, "SigCgt") & (1 << (libc::SIGHUP - 1)),
        0,
        "the pre-exec child still runs the observer's hangup handler"
    );
    child.release().unwrap();
    assert_eq!(
        signal_mask(&pid, "SigCgt") & (1 << (libc::SIGHUP - 1)),
        0,
        "the command catches SIGHUP"
    );
    assert_eq!(
        signal_mask(&pid, "SigIgn") & (1 << (libc::SIGHUP - 1)),
        0,
        "the command ignores SIGHUP"
    );
    assert_eq!(child.terminate_and_reap().unwrap(), 128 + libc::SIGTERM);
}

/// Best-effort restore of the child-subreaper flag. Only the SIGKILL
/// probe below sets it, and only while holding the signal-test mutex.
struct SubreaperGuard;

/// Kills and reaps one test-owned process on drop unless disarmed,
/// so a failing assertion (a panic) can never leave a fixture behind.
/// The reap is bounded: a pid that is not (or no longer) this
/// process's child is still killed, then left to its own parent.
struct ChildKillGuard {
    pid: Option<libc::pid_t>,
}

impl ChildKillGuard {
    fn new(pid: libc::pid_t) -> Self {
        Self { pid: Some(pid) }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let Some(pid) = self.pid.take() else {
            return;
        };
        // SAFETY: signals and waits on the exact guarded pid only.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut status = 0;
            // SAFETY: status is a live out-param.
            let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if waited == pid
                || (waited < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR))
            {
                return;
            }
            if Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn child_kill_guard_kills_and_reaps_on_panic() {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = ChildKillGuard::new(pid);
        panic!("a failing probe assertion");
    }));
    assert!(unwound.is_err());
    let mut status = 0;
    // SAFETY: status is a live out-param.
    let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1, "the guard must have reaped the child");
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    drop(child);
}

#[test]
fn child_kill_guard_leaves_a_disarmed_child_alone() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let mut guard = ChildKillGuard::new(pid);
    guard.disarm();
    drop(guard);
    assert!(
        child.try_wait().unwrap().is_none(),
        "a disarmed guard kills nothing"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

impl Drop for SubreaperGuard {
    fn drop(&mut self) {
        // SAFETY: prctl with only integer arguments.
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);
        }
    }
}

/// One `/proc/<pid>/stat` state letter, or `None` once the pid is gone.
fn child_stat_state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.split(' ').nth(2)?.chars().next()
}

/// Reaps a direct child, blocking. The caller guarantees the child is
/// already dead or has an unstoppable signal pending.
fn reap_blocking(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    loop {
        // SAFETY: pid names a direct child; status is a live out-param.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited == pid {
            return status;
        }
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR),
            "reaping pid {pid} failed"
        );
    }
}

/// The SIGKILL probe's intermediate parent. Panic-free by construction:
/// this runs in a fork child that shares the test binary's address
/// space, so every failure exits with a distinct code instead of
/// unwinding into the harness. Diverges (until SIGKILLed) on success.
fn sigkill_probe_intermediate(mut writer: File, sleeper: &Path, test_pid: libc::pid_t) -> ! {
    let exit = |code: i32| -> ! {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(code) };
    };
    // Die with the test: a killed test binary must not leave this
    // intermediate paused forever, holding the sleeper stopped where
    // its alarm can never fire. The getppid check closes the race
    // with a test that died before the prctl.
    // SAFETY: prctl and getppid with only integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } != 0 {
        exit(10);
    }
    if unsafe { libc::getppid() } != test_pid {
        exit(10);
    }
    // As a release build spawns: this probe observes production
    // parent-death behaviour, which the test-only signal would change.
    let mut child = match super::spawn_with_production_parent_death(
        OsString::from(sleeper.as_os_str()),
        Vec::new(),
    ) {
        Ok(child) => child,
        Err(_) => exit(11),
    };
    if child.release().is_err() {
        exit(12);
    }
    if child.pin().send_signal(libc::SIGSTOP).is_err() {
        exit(13);
    }
    let pidfd = match child.pin().pidfd() {
        Ok(pidfd) => pidfd,
        Err(_) => exit(14),
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while !original_child_is_stopped(pidfd) {
        if Instant::now() >= deadline {
            exit(15);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let pid = child.pid().to_ne_bytes();
    if writer.write_all(&pid).is_err() {
        exit(16);
    }
    loop {
        // SAFETY: pause waits for a signal; the parent SIGKILLs us.
        unsafe { libc::pause() };
    }
}

/// F-T4-4 observation: what happens to a stopped owned child when the
/// observer dies by SIGKILL. A forked intermediate plays the observer —
/// it spawns, releases, and stops a sleeper in its own session, reports
/// its pid, then waits to be SIGKILLed — while this process, briefly a
/// subreaper, reaps the orphan and records that the SIGCONT
/// parent-death signal resumes it instead of stranding it in T.
#[test]
fn sigkill_of_the_observer_resumes_a_stopped_owned_child() {
    use std::io::Read as _;

    let _signal_guard = ActualSignalTestGuard::hold();
    // SAFETY: prctl with only integer arguments.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0,
        "this probe needs the subreaper flag to reap the orphan"
    );
    let _subreaper = SubreaperGuard;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_bounded_sleeper(fixture_dir.path(), 120);
    let (reader, writer) = pipe_pair();
    // SAFETY: getpid has no arguments.
    let test_pid = unsafe { libc::getpid() };
    // SAFETY: fork in a test thread; the child never touches a lock
    // (spawn takes none) and exits via _exit on every failure path.
    let parent = unsafe { libc::fork() };
    assert!(parent >= 0, "forking the probe intermediate");
    if parent == 0 {
        drop(reader);
        close_inherited_in_test_fork(&writer);
        sigkill_probe_intermediate(writer, &sleeper, test_pid);
    }
    // Every failure below unwinds through these guards: the paused
    // intermediate and the orphan are killed and reaped, never left.
    let parent_guard = ChildKillGuard::new(parent);
    drop(writer);
    let mut pid = [0u8; 4];
    let mut reader = reader;
    reader
        .read_exact(&mut pid)
        .expect("the probe intermediate died before reporting its stopped child");
    let orphan = u32::from_ne_bytes(pid);
    let mut orphan_guard = ChildKillGuard::new(orphan as libc::pid_t);
    // Rebind after the orphan's guard so an unwind drops (kills and
    // reaps) the intermediate first: the orphan is then this
    // subreaper's child, and its own guard can reap it too.
    let mut parent_guard = parent_guard;
    // SAFETY: signaling the exact intermediate only, then reaping it.
    assert_eq!(unsafe { libc::kill(parent, libc::SIGKILL) }, 0);
    let parent_status = reap_blocking(parent);
    parent_guard.disarm();
    assert!(
        libc::WIFSIGNALED(parent_status) && libc::WTERMSIG(parent_status) == libc::SIGKILL,
        "the probe intermediate was not SIGKILLed: status {parent_status:#x}"
    );

    // The orphaned-process-group rule, if it fires, delivers SIGHUP and
    // SIGCONT promptly at orphaning; the SIGCONT parent-death signal
    // lands with the death itself. Anything still stopped after this
    // window was stranded, not hung up.
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut seen = Vec::new();
    let resumed = loop {
        match child_stat_state(orphan) {
            None => break false,
            Some(state) => {
                if seen.last() != Some(&state) {
                    seen.push(state);
                }
                if state != 'T' {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    };
    assert!(
        resumed,
        "the orphaned stopped child stayed stopped (states seen: {seen:?})"
    );

    // Cleanup, and the resume proof: the orphan must be alive until
    // this SIGKILL lands, then reaped without residue.
    // SAFETY: signaling the exact orphan only.
    assert_eq!(
        unsafe { libc::kill(orphan as libc::pid_t, libc::SIGKILL) },
        0,
        "the resumed orphan died before cleanup"
    );
    let orphan_status = reap_blocking(orphan as libc::pid_t);
    orphan_guard.disarm();
    assert!(
        libc::WIFSIGNALED(orphan_status) && libc::WTERMSIG(orphan_status) == libc::SIGKILL,
        "the resumed orphan did not die by the cleanup SIGKILL: status {orphan_status:#x}"
    );
}

#[test]
fn capture_end_only_allows_handoff_for_clean_duration_expiry() {
    assert!(CaptureEnd::DurationExpired.allows_handoff(false));
    assert!(!CaptureEnd::DurationExpired.allows_handoff(true));
    assert!(!CaptureEnd::LimitReached.allows_handoff(false));
    assert!(!CaptureEnd::TargetExit.allows_handoff(false));
    assert!(!CaptureEnd::Signal.allows_handoff(false));
    assert!(!CaptureEnd::Error.allows_handoff(false));
}

#[test]
fn default_trace_bound_resolver_none_is_10m() {
    assert_eq!(resolve_trace_max_events(None), 10_000_000);
}

#[test]
fn drain_cadence_defaults_to_the_mode_constant() {
    assert_eq!(resolve_drain_cadence(Kind::Profile, None), PROFILE_CADENCE);
    assert_eq!(resolve_drain_cadence(Kind::Trace, None), TRACE_CADENCE);
}

#[test]
fn drain_cadence_override_wins_on_both_modes() {
    let custom = Duration::from_millis(50);
    assert_eq!(resolve_drain_cadence(Kind::Profile, Some(custom)), custom);
    assert_eq!(resolve_drain_cadence(Kind::Trace, Some(custom)), custom);
}

#[test]
fn ring_bytes_default_is_the_bpf_constant() {
    assert_eq!(resolve_ring_bytes(None), p11scope_ebpf_common::RING_BYTES);
    assert_eq!(resolve_ring_bytes(Some(1 << 20)), 1 << 20);
    assert_eq!(
        resolve_journal_ring_bytes(None),
        p11scope_ebpf_common::JOINT_RING_BYTES
    );
    assert_eq!(resolve_journal_ring_bytes(Some(1 << 20)), 1 << 20);
}

/// The loader (`prepare_inner_unlinked_with_object`) and the
/// `capture_profile` disclosure share `resolve_capture_ring_bytes`, so a
/// per-policy default cannot misreport the loaded ring. Pins the table:
/// explicit wins, journal takes the joint ring, aggregate policies keep
/// 4 MiB, per-call policies take the 32 MiB default.
#[test]
fn capture_ring_bytes_resolve_per_policy() {
    let joint = p11scope_ebpf_common::JOINT_RING_BYTES;
    let default = p11scope_ebpf_common::RING_BYTES;
    assert_eq!(AGGREGATE_RING_BYTES, 4 * 1024 * 1024);
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert_eq!(resolve_capture_ring_bytes(policy, false, None), default);
        assert_eq!(resolve_capture_ring_bytes(policy, true, None), joint);
    }
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Timestamps),
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Latency),
    ] {
        assert_eq!(
            policy.config_bit(),
            p11scope_ebpf_common::FLAG_POLICY_AGGREGATE
        );
        assert_eq!(
            resolve_capture_ring_bytes(policy, false, None),
            AGGREGATE_RING_BYTES
        );
        assert_eq!(resolve_capture_ring_bytes(policy, true, None), joint);
        assert_eq!(
            resolve_capture_ring_bytes(policy, false, Some(1 << 26)),
            1 << 26
        );
    }
    assert_eq!(
        resolve_capture_ring_bytes(CapturePolicy::Allowlisted, true, Some(4096)),
        4096
    );
    assert_eq!(
        CapturePolicy::from_cli("metrics", false, false).unwrap(),
        CapturePolicy::AggregateOnly
    );
}

/// The `capture_profile` disclosure stays on the loader's resolver: a
/// return to `resolve_ring_bytes` would disclose 32 MiB while a metrics
/// capture loads 4 MiB. The loader call is pinned by
/// `the_self_probe_and_the_capture_share_one_object_loader`.
#[test]
fn capture_profile_discloses_the_loader_ring_resolver() {
    let disclosure = concat!(
        "ring_bytes: resolve_capture_",
        "ring_bytes(policy, false, ring_bytes),"
    );
    crate::test_support::split_sources::assert_count_in_run(disclosure, 1, "one disclosure");
    crate::test_support::split_sources::assert_absent_in_run(
        concat!("ring_bytes: resolve_", "ring_bytes("),
        "no disclosure through the per-call default",
    );
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    assert!(
        profile.contains(disclosure),
        "the disclosure sits in capture_profile"
    );
}

/// DR-CLASSIC-PID0: an `auto` fallback is disclosed on stderr before the
/// readiness line (which stays byte-identical); none without one.
#[test]
fn an_attach_fallback_is_disclosed_before_the_readiness_line() {
    assert_eq!(attach_fallback_line(None), None);
    assert_eq!(
        attach_fallback_line(Some("the uprobe-multi functional probe failed: EINVAL")),
        Some(
            "p11scope: attach backend: per-offset links (the uprobe-multi functional \
                 probe failed: EINVAL)"
                .to_string()
        )
    );
}

#[test]
fn task_8d_attach_mechanism_requires_a_successfully_owned_link() {
    assert!(attach_mechanisms(0, false, false).is_empty());
    assert_eq!(attach_mechanisms(0, true, false), ["per-offset"]);
    assert_eq!(attach_mechanisms(2, false, false), ["per-offset"]);
}

#[test]
fn attach_mechanism_reports_multi_for_group_links_sorted_with_dynamic() {
    assert_eq!(attach_mechanisms(2, false, true), ["uprobe-multi"]);
    assert_eq!(
        attach_mechanisms(2, true, true),
        ["per-offset", "uprobe-multi"]
    );
    assert_eq!(attach_mechanisms(2, true, false), ["per-offset"]);
}
