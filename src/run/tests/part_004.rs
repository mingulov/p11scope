
/// One process's post-exec environment as `NAME=value` strings
/// (`/proc/<pid>/environ`, NUL-separated).
fn child_environ(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/environ"))
        .unwrap()
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect()
}

#[test]
fn spawned_child_environment_passes_sentinels_and_strips_controlled_names() {
    // The spawn core with an explicit non-drop identity and a sentinel
    // environment: the sentinels pass through, SUDO_*/P11SCOPE_* do
    // not. Observed through /proc after the release proves the exec —
    // a pre-exec read would still show the inherited table.
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let identity = ChildIdentity {
        uid,
        gid,
        sudo_drop: None,
        run_as: None,
    };
    let mut child = OwnedChild::spawn_for_test(
        OsString::from("/bin/sleep"),
        vec![OsString::from("30")],
        identity,
        vec![
            (
                OsString::from("RUN_SPAWN_SENTINEL"),
                OsString::from("pass-me"),
            ),
            (OsString::from("SUDO_HOME"), OsString::from("/root")),
            (OsString::from("SUDO_UID"), OsString::from("0")),
            (
                OsString::from("P11SCOPE_TEST_SPAWN_SENTINEL"),
                OsString::from("strip-me"),
            ),
        ],
    )
    .unwrap();
    child.release().unwrap();
    let environ = child_environ(child.pid());
    assert!(
        environ
            .iter()
            .any(|entry| entry == "RUN_SPAWN_SENTINEL=pass-me"),
        "{environ:?}"
    );
    assert!(
        !environ.iter().any(|entry| entry.starts_with("SUDO_")),
        "{environ:?}"
    );
    assert!(
        !environ
            .iter()
            .any(|entry| entry.starts_with("P11SCOPE_TEST_")),
        "{environ:?}"
    );
    child.terminate_and_reap().unwrap();
}

#[test]
#[ignore = "privileged: drops a child to a non-root account; run as root with --ignored --test-threads=1"]
fn privileged_spawned_child_home_matches_the_target_passwd_row() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root: the drop needs privilege"
    );
    let target =
        production_passwd_by_name(OsStr::new("nobody")).expect("the nobody account exists");
    let probes = InvokerProbes {
        passwd: &production_passwd_lookup,
        passwd_by_name: &production_passwd_by_name,
        grouplist: &production_group_lookup,
        dir_owner: &production_dir_owner,
    };
    // The sudo-drop shape: a root observer, SUDO_* naming the target.
    let uid_text = target.uid.to_string();
    let gid_text = target.gid.to_string();
    let identity = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new(&uid_text)),
        Some(OsStr::new(&gid_text)),
        &probes,
    )
    .unwrap();
    let expected_groups = identity
        .sudo_drop
        .as_ref()
        .expect("the sudo-drop session resolves")
        .groups
        .clone();
    let mut child = OwnedChild::spawn_for_test(
        OsString::from("/bin/sleep"),
        vec![OsString::from("30")],
        identity,
        vec![
            (OsString::from("HOME"), OsString::from("/root")),
            (OsString::from("USER"), OsString::from("root")),
            (
                OsString::from("MAIL"),
                OsString::from("/var/spool/mail/root"),
            ),
            (
                OsString::from("XDG_RUNTIME_DIR"),
                OsString::from("/run/user/0"),
            ),
            (
                OsString::from("RUN_SPAWN_SENTINEL"),
                OsString::from("pass-me"),
            ),
        ],
    )
    .unwrap();
    child.release().unwrap();
    let environ = child_environ(child.pid());
    let home = format!("HOME={}", target.home.to_string_lossy());
    let user = format!("USER={}", target.name.to_string_lossy());
    assert!(environ.iter().any(|entry| entry == &home), "{environ:?}");
    assert!(environ.iter().any(|entry| entry == &user), "{environ:?}");
    assert!(
        !environ.iter().any(|entry| entry.starts_with("MAIL=")),
        "{environ:?}"
    );
    // I1: nobody has no provable /run/user/<uid>, so the inherited
    // runtime dir strips rather than leaks.
    assert!(
        !environ
            .iter()
            .any(|entry| entry.starts_with("XDG_RUNTIME_DIR=")),
        "{environ:?}"
    );
    assert!(
        environ
            .iter()
            .any(|entry| entry == "RUN_SPAWN_SENTINEL=pass-me"),
        "{environ:?}"
    );
    // And the child really runs as the target account.
    let status = std::fs::read_to_string(format!("/proc/{}/status", child.pid())).unwrap();
    let uids = format!(
        "Uid:\t{}\t{}\t{}\t{}",
        target.uid, target.uid, target.uid, target.uid
    );
    assert!(status.lines().any(|line| line == uids), "{status}");
    // M9: the drop's groups plus the hardening (no caps, no_new_privs).
    let groups_line = status
        .lines()
        .find(|line| line.starts_with("Groups:"))
        .expect("status carries a Groups line");
    let mut actual: Vec<libc::gid_t> = groups_line
        .strip_prefix("Groups:")
        .unwrap_or_default()
        .split_whitespace()
        .map(|gid| gid.parse().expect("a decimal gid"))
        .collect();
    actual.sort_unstable();
    let mut expected = expected_groups;
    expected.sort_unstable();
    assert_eq!(actual, expected, "{status}");
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000"),
        "{status}"
    );
    assert!(
        status.lines().any(|line| line == "NoNewPrivs:\t1"),
        "{status}"
    );
    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_executes_the_opened_inode_after_path_retarget() {
    let directory = tempfile::tempdir().unwrap();
    let command = directory.path().join("command");
    let replacement = directory.path().join("replacement");
    // Waited-child copies: this test execs `command`, and an in-process
    // copy would hold it open for writing across concurrent forks.
    // (`set_permissions` only calls chmod, which opens no fd.)
    copy_executable_via_waited_child(std::path::Path::new("/bin/true"), &command);
    copy_executable_via_waited_child(std::path::Path::new("/bin/false"), &replacement);
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut child = OwnedChild::spawn(command.clone().into_os_string(), Vec::new()).unwrap();
    std::fs::rename(replacement, command).unwrap();
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_direct_sleep_avoids_multicall_applet_misdispatch() {
    let mut child = spawn("/bin/sleep", &["0"]);
    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
}

#[test]
fn owned_child_exec_closes_the_launch_descriptor() {
    let executable = std::fs::metadata("/bin/sleep").unwrap();
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    assert!(child.still_running(), "sleep exited before fd inspection");

    for descriptor in std::fs::read_dir(format!("/proc/{}/fd", child.pid())).unwrap() {
        let descriptor = descriptor.unwrap();
        let metadata = match descriptor.path().metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => panic!(
                "inspecting owned child descriptor {}: {error}",
                descriptor.path().display()
            ),
        };
        assert_ne!(
            (metadata.dev(), metadata.ino()),
            (executable.dev(), executable.ino()),
            "the opened executable descriptor survived exec"
        );
    }
    assert!(child.still_running(), "sleep exited during fd inspection");

    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_exec_preserves_no_new_privs() {
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();

    let status = std::fs::read_to_string(format!("/proc/{}/status", child.pid())).unwrap();
    let no_new_privs = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .map(str::trim);
    assert_eq!(no_new_privs, Some("1"));

    child.terminate_and_reap().unwrap();
}

#[test]
fn owned_child_does_not_inherit_unrelated_descriptors() {
    let fds = crate::test_support::cloexec_pipe();
    // The read end must be inheritable: the test is about the program not
    // getting it all the same.
    // SAFETY: clears the flags of our own descriptor.
    assert_eq!(unsafe { libc::fcntl(fds[0], libc::F_SETFD, 0) }, 0);
    // SAFETY: successful pipe returned two distinct owned descriptors.
    let inherited = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let _writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("leaked");
    let mut child = spawn(
        "/bin/sh",
        &[
            "-c",
            &format!(
                "if [ -e /proc/self/fd/{} ]; then printf leaked > {}; fi",
                inherited.as_raw_fd(),
                marker.display()
            ),
        ],
    );

    child.release().unwrap();
    assert_eq!(
        child.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(0)
    );
    assert!(!marker.exists(), "owned child inherited an unrelated fd");
}

/// Descriptors numbered 3 and up that `pid` holds right now.
fn open_descriptors_above_stdio(pid: u32) -> Vec<(i32, std::path::PathBuf)> {
    let mut open: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let fd: i32 = entry.file_name().to_str().unwrap().parse().unwrap();
            (fd, std::fs::read_link(entry.path()).unwrap_or_default())
        })
        .filter(|(fd, _)| *fd > 2)
        .collect();
    open.sort();
    open
}

/// DR-RUN-FD regression. A sibling forked while another child's handoff
/// pipes are still open in the parent inherits them. Marking them
/// close-on-exec is not enough: an unreleased (here also stopped)
/// sibling never execs, so it kept the first child's exec pipe open and
/// that child's release ran into its deadline although it had exec'd.
#[test]
fn a_sibling_forked_inside_a_handoff_window_does_not_delay_that_release() {
    let sibling = std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot = sibling.clone();
    AFTER_FORK_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let sibling = spawn("/bin/sh", &["-c", "exit 0"]);
            wait_for_session_leader(&sibling);
            sibling.pin().send_signal(libc::SIGSTOP).unwrap();
            *slot.borrow_mut() = Some(sibling);
        }));
    });
    let mut first = spawn("/bin/sh", &["-c", "exit 7"]);
    let sibling = sibling
        .borrow_mut()
        .take()
        .expect("the hook forks the sibling inside the first handoff window");
    let outside = duplicate_fd(sibling.pin().pidfd().unwrap());
    wait_until(
        || original_child_is_stopped(outside.as_fd()),
        "the sibling never stopped behind its barrier",
    );

    let started = Instant::now();
    let released = first.release();
    let elapsed = started.elapsed();
    assert!(
        released.is_ok(),
        "{released:?} after {elapsed:?}: an unreleased sibling held the exec pipe"
    );
    assert_eq!(
        first.wait_for(None, false).unwrap(),
        ChildOutcome::Exited(7)
    );
    drop(sibling);
}

/// What a fork-child closer probe reports: every descriptor from 3 up
/// still open as (fd, close-on-exec), and the expected keep set.
type CloserReport = (Vec<(i32, bool)>, Vec<i32>);

/// Forks, runs the closer with `keep`, and reports every descriptor from
/// 3 up still open in the fork child as (fd, close-on-exec).
fn descriptors_left_by_closer(use_close_range: bool) -> CloserReport {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let unrelated: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let trailing = File::open("/dev/null").unwrap();
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: as above; every descriptor named here is live or probed.
        unsafe {
            let code = match close_inherited_descriptors(keep, use_close_range) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let mut report = [0i32; 64];
            let mut used = 0;
            for fd in 3..8192 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && used < report.len() {
                    report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                    used += 1;
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed: status {status:#x}"
    );
    let left = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, unrelated, trailing));
    (left, expected)
}

#[test]
fn the_closer_keeps_exactly_its_keep_set_close_on_exec() {
    for use_close_range in [true, false] {
        let (left, expected) = descriptors_left_by_closer(use_close_range);
        assert_eq!(
            left,
            expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
            "use_close_range={use_close_range}"
        );
    }
}

/// A close-on-exec duplicate of `file` at the lowest free number from
/// `at` up. Places a descriptor high without opening hundreds below it:
/// parallel tests share one soft RLIMIT_NOFILE, often 1024. Unlike
/// `dup2` onto a fixed number, F_DUPFD_CLOEXEC never replaces a
/// descriptor a concurrent test holds there.
fn duplicate_at_or_above(file: &File, at: i32) -> OwnedFd {
    // SAFETY: F_DUPFD_CLOEXEC of a live descriptor returns a new owned one.
    let duplicated = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, at) };
    assert!(
        duplicated >= at,
        "placing a descriptor at or above {at}: {} (the soft RLIMIT_NOFILE must exceed it)",
        io::Error::last_os_error()
    );
    // SAFETY: as above.
    unsafe { OwnedFd::from_raw_fd(duplicated) }
}

/// Like `descriptors_left_by_closer`, but with unrelated descriptors
/// placed above `soft` and the fork child lowering its own
/// RLIMIT_NOFILE below them first (per-process: the parent's limits are
/// untouched). `hard` pins the child's hard limit, or keeps the current
/// one. The child exits 120 when its own limit setup fails.
fn descriptors_left_by_closer_above_limit(soft: u64, hard: Option<u64>) -> CloserReport {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let low: Vec<File> = (0..3).map(|_| File::open("/dev/null").unwrap()).collect();
    let soft_fd = i32::try_from(soft).unwrap();
    let unrelated = [
        duplicate_at_or_above(&null, soft_fd + 88),
        duplicate_at_or_above(&null, soft_fd + 388),
    ];
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    let highest = unrelated
        .iter()
        .map(|fd| fd.as_raw_fd() as u64)
        .max()
        .unwrap_or(0);
    assert!(
        highest > soft,
        "the setup must push descriptors above the lowered soft limit {soft}, highest is {highest}"
    );
    let mut current = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit64 get on pid 0 with a live out-param.
    let read = unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut current,
        )
    };
    assert_eq!(
        read,
        0,
        "reading RLIMIT_NOFILE: {}",
        io::Error::last_os_error()
    );
    assert!(
        current.rlim_cur > highest,
        "this test needs room for its own descriptors, soft limit is {}",
        current.rlim_cur
    );
    let hard_target = hard.unwrap_or(current.rlim_max);
    assert!(
        hard_target >= soft,
        "the child's hard limit {hard_target} must admit its soft limit {soft}"
    );
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: soft,
                rlim_max: hard_target,
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // SAFETY: as above; every descriptor named here is live or probed.
            let code = match close_inherited_descriptors(keep, false) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let mut report = [0i32; 64];
            let mut used = 0;
            for fd in 3..8192 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 && used < report.len() {
                    report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                    used += 1;
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed above the lowered limit: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let left = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, low, unrelated));
    (left, expected)
}

/// DR-RUN-FD regression: a fallback bounded by the soft RLIMIT_NOFILE
/// misses inheritable descriptors opened before the limit was lowered
/// (a shell's `exec 900>f` surviving `ulimit -Sn 512`) and leaks them
/// into the workload. The enumeration must close above the soft limit.
#[test]
fn the_fallback_closes_descriptors_above_the_soft_limit() {
    let (left, expected) = descriptors_left_by_closer_above_limit(512, None);
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "the enumeration must close above the soft limit"
    );
}

/// Only the enumeration reaches above the hard limit (lowered below open
/// descriptors by a privileged ancestor): the bounded sweep honestly
/// stops there.
#[test]
fn the_fallback_closes_descriptors_above_the_hard_limit() {
    let (left, expected) = descriptors_left_by_closer_above_limit(256, Some(256));
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "only enumeration reaches above the hard limit"
    );
}

/// The bounded sweep (the no-/proc last resort) reaches past the soft
/// limit to the hard one. A single high descriptor past a lowered soft
/// limit closes; the out-of-range report pipe is untouched.
#[test]
fn the_bounded_sweep_reaches_past_the_soft_limit() {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    let high = duplicate_at_or_above(&null, 600);
    let target = high.as_raw_fd();
    let mut current = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prlimit64 get on pid 0 with a live out-param.
    let read = unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut current,
        )
    };
    assert_eq!(
        read,
        0,
        "reading RLIMIT_NOFILE: {}",
        io::Error::last_os_error()
    );
    // The child's hard limit must still admit the target: the sweep
    // reaches it only through the hard limit.
    let hard = current.rlim_max.min(4096);
    assert!(
        hard > target as u64,
        "the hard limit {hard} must exceed the high descriptor {target}"
    );
    let writer_fd = writer.as_raw_fd();
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: 512,
                rlim_max: hard,
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // SAFETY: sweeping one live number; the report pipe is out
            // of range.
            let code = match close_sweep_range(target as u32, target as u32) {
                Ok(()) => 0,
                Err(errno) => errno,
            };
            let target_open = i32::from(libc::fcntl(target, libc::F_GETFD) >= 0);
            let writer_open = i32::from(libc::fcntl(writer_fd, libc::F_GETFD) >= 0);
            let report = [target_open, writer_open];
            libc::write(
                writer_fd,
                report.as_ptr().cast(),
                report.len() * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "sweep failed: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    assert_eq!(
        report.as_slice(),
        &[0, 1],
        "the sweep must close the high target and leave the pipe"
    );
    drop((null, high));
}

/// One dense-table attempt: pins the child's limits at the parent's
/// first free number, so every number below them is occupied, proves the
/// density with a probe open (EMFILE), and runs the closer. Returns
/// `None` when parallel churn opened a hole before the fork (the probe
/// succeeds), so the caller retries; the closer result otherwise.
fn dense_table_attempt() -> Option<CloserReport> {
    let (mut reader, writer) = pipe_pair();
    let null = File::open("/dev/null").unwrap();
    // SAFETY: dup of a live descriptor returns a new owned, inheritable one.
    let kept = unsafe { OwnedFd::from_raw_fd(libc::dup(null.as_raw_fd())) };
    // First free number: everything below is occupied, so pinning the
    // limits there leaves the child no free number at all.
    let mut edge = 3u32;
    // SAFETY: fcntl probes of numbers below the soft limit.
    while unsafe { libc::fcntl(edge as i32, libc::F_GETFD) } >= 0 {
        edge += 1;
    }
    // Doomed descriptors at and above the edge: the bounded sweep stops
    // below them, so only the victim-fed enumeration passes.
    let edge_fd = edge as i32;
    let high = [
        duplicate_at_or_above(&null, edge_fd),
        duplicate_at_or_above(&null, edge_fd + 40),
        duplicate_at_or_above(&null, edge_fd + 200),
    ];
    // Unsorted, with a stdio entry the closer must leave alone.
    let keep = [kept.as_raw_fd(), 1, writer.as_raw_fd()];
    // SAFETY: the child runs only raw syscalls on stack data, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        unsafe {
            let lowered = libc::rlimit64 {
                rlim_cur: u64::from(edge),
                rlim_max: u64::from(edge),
            };
            if libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &lowered,
                std::ptr::null::<libc::rlimit64>(),
            ) != 0
            {
                libc::_exit(120);
            }
            // Density probe: a raw open must fail with EMFILE (a hole
            // opened by parallel churn after the scan retries instead).
            const SELF_FD: &[u8; 14] = b"/proc/self/fd\0";
            let probe = libc::open(
                SELF_FD.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            let dense = i32::from(probe < 0 && last_errno() == libc::EMFILE);
            if probe >= 0 {
                libc::close(probe);
            }
            let mut report = [0i32; 65];
            report[0] = dense;
            let mut used = 1;
            let mut code = 0;
            if dense == 1 {
                // SAFETY: as above; the sweep alone cannot reach the
                // descriptors above the pinned edge, so only the
                // victim-fed enumeration passes.
                code = match close_inherited_descriptors(keep, false) {
                    Ok(()) => 0,
                    Err(errno) => errno,
                };
                for fd in 3..8192 {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 && used < report.len() {
                        report[used] = fd * 2 + i32::from(flags & libc::FD_CLOEXEC != 0);
                        used += 1;
                    }
                }
            }
            libc::write(
                writer.as_raw_fd(),
                report.as_ptr().cast(),
                used * std::mem::size_of::<i32>(),
            );
            libc::_exit(code);
        }
    }
    drop(writer);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut bytes).unwrap();
    let status = reap_blocking(pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "closer failed in a dense table: status {status:#x} (120 pins the child's own setrlimit)"
    );
    let report: Vec<i32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| i32::from_ne_bytes(*chunk))
        .collect();
    let (dense, entries) = report.split_first().unwrap();
    if *dense != 1 {
        return None;
    }
    let left = entries
        .iter()
        .map(|entry| (entry / 2, entry % 2 == 1))
        .collect();
    let mut expected = vec![kept.as_raw_fd(), keep[2]];
    expected.sort();
    drop((null, high));
    Some((left, expected))
}

/// A dense table under a lowered limit leaves no free number for the
/// enumeration handle itself: the closer frees one sacrificial non-keep
/// descriptor and still closes exactly. The pinned edge also sits below
/// open descriptors, so the bounded sweep alone cannot pass.
#[test]
fn the_fallback_frees_a_number_in_a_dense_table() {
    let mut held = None;
    for _ in 0..8 {
        if let Some(result) = dense_table_attempt() {
            held = Some(result);
            break;
        }
    }
    let Some((left, expected)) = held else {
        panic!("the dense-table setup never held for 8 attempts");
    };
    assert_eq!(
        left,
        expected.iter().map(|fd| (*fd, true)).collect::<Vec<_>>(),
        "the victim-fed enumeration must close exactly"
    );
}

/// Outcome of one refused-close_range fork: the filter-install errno,
/// the closer errno, the descriptors left, the expected keeps, and
/// sample unrelated numbers (proving the negative arm closed nothing).
struct RefusedCloseOutcome {
    install: i32,
    closer: i32,
    left: Vec<(i32, bool)>,
    expected: Vec<i32>,
    sample: Vec<i32>,
}
