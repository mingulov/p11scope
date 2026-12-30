//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/member_stop/watchdog.rs

use super::*;
use crate::fixture_guard::DieWithParent as _;

/// Harness entry for [`WatchdogLauncher::TestHarness`]: a no-op
/// unless the launcher's environment names what to guard, in which
/// case this test process becomes the watchdog and exits with its
/// code.
#[test]
fn watchdog_harness_entry() {
    let Ok(spec) = std::env::var(TEST_ENTRY_ENV) else {
        return;
    };
    let mut lines = spec.lines();
    let (Some(root), Some(run), Some(exempt)) = (lines.next(), lines.next(), lines.next()) else {
        panic!("root, run cgroup and exempt tgid: {spec:?}");
    };
    std::process::exit(watchdog_main(
        RunTree {
            cgroup_root: PathBuf::from(root),
            run_cgroup: PathBuf::from(run),
        },
        exempt.parse().expect("exempt tgid"),
    ));
}

/// A file that may not be executed: the message says what to change.
#[test]
fn a_refused_watchdog_start_says_how_to_put_it_right() {
    use std::os::unix::fs::PermissionsExt as _;
    let holder = tempfile::tempdir().expect("folder");
    let file = holder.path().join("program");
    std::fs::write(&file, "#!/bin/sh\n").expect("file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).expect("mode");
    let refused = crate::process::child::command(&file)
        .spawn()
        .expect_err("not executable");
    assert!(start_refused(&refused).contains("chmod 755 "), "{refused}");
    let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(!start_refused(&missing).contains("chmod"));
}

/// `hidepid` (any value but `off`, as `ProtectProc=` mounts it) on
/// the `/proc` mount hides other users' processes from a watchdog
/// without the ptrace capability.
#[test]
fn hidepid_proc_mounts_are_detected() {
    let line = |point: &str, options: &str| {
        format!("30 22 0:5 / {point} rw,nosuid shared:5 - proc proc {options}\n")
    };
    assert!(!proc_hides_pids(&line("/proc", "rw")));
    assert!(!proc_hides_pids(&line("/proc", "rw,hidepid=off")));
    assert!(!proc_hides_pids(&line("/proc", "rw,subset=pid")));
    assert!(proc_hides_pids(&line("/proc", "rw,hidepid=invisible")));
    assert!(proc_hides_pids(&line("/proc", "rw,hidepid=noaccess,gid=4")));
    assert!(proc_hides_pids(&line("/proc", "rw,hidepid=ptraceable")));
    assert!(proc_hides_pids(&line("/proc", "rw,hidepid=2")));
    assert!(
        !proc_hides_pids(&line("/run/other", "rw,hidepid=invisible")),
        "only the /proc mount"
    );
}

#[test]
fn the_watchdog_keeps_ptrace_only_under_hidepid() {
    assert_eq!(watchdog_keep_set(false), 1u64 << CAP_KILL_BIT);
    assert_eq!(
        watchdog_keep_set(true),
        (1u64 << CAP_KILL_BIT) | (1u64 << CAP_SYS_PTRACE_BIT)
    );
}

#[test]
fn ready_notes_are_collected_before_the_ready_line() {
    let seen = format!(
        "harness noise\n{NOTE}dropping capabilities: EPERM\n{NOTE}no_new_privs: EINVAL\n\n{READY}\n"
    );
    assert_eq!(
        ready_notes(seen.as_bytes()),
        vec![
            "dropping capabilities: EPERM".to_string(),
            "no_new_privs: EINVAL".to_string()
        ]
    );
    assert!(ready_notes(format!("\n{READY}\n").as_bytes()).is_empty());
}

#[test]
fn the_entry_takes_only_its_hidden_argument() {
    let args = |list: &[&str]| {
        list.iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>()
            .into_iter()
    };
    assert_eq!(entry(args(&["p11scope", "run", "--", "true"])), None);
    assert_eq!(entry(args(&["p11scope"])), None);
    assert_eq!(entry(args(&["p11scope", WATCHDOG_ARG])), Some(2));
    assert_eq!(
        entry(args(&["p11scope", WATCHDOG_ARG, "/a", "/b", "c"])),
        Some(2)
    );
    assert_eq!(
        entry(args(&["p11scope", WATCHDOG_ARG, "/a", "/b"])),
        Some(2)
    );
    assert_eq!(
        entry(args(&["p11scope", WATCHDOG_ARG, "/a", "/b", "7", "8"])),
        Some(2)
    );
}

/// A run tree that lists only `pids`: a scratch directory stands in
/// for the cgroup root, with this test process's own cgroup path
/// below it (so `/proc/<pid>/cgroup` of a child places it inside) and
/// a `cgroup.procs` naming only the given children. The sweep then
/// sees nothing else of the test executable's cgroup.
fn listed_tree(pids: &[u32]) -> (tempfile::TempDir, RunTree) {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let relative = scopekit_procfs::cgroup::cgroup_v2_relative(&own)
        .expect("a cgroup v2 line for the test process")
        .to_string();
    let root = tempfile::tempdir().unwrap();
    let run = root.path().join(relative);
    std::fs::create_dir_all(&run).unwrap();
    let list: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(run.join("cgroup.procs"), list).unwrap();
    let tree = RunTree {
        cgroup_root: root.path().to_path_buf(),
        run_cgroup: run,
    };
    (root, tree)
}

fn stopped_sleep() -> std::process::Child {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    // SAFETY: signals our own child.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGSTOP);
    }
    while !process_stopped(child.id()) {
        std::thread::sleep(Duration::from_millis(2));
    }
    child
}

fn resumes_within(pid: u32, wait: Duration) -> bool {
    let end = std::time::Instant::now() + wait;
    while std::time::Instant::now() < end {
        if !process_stopped(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

/// A handle dropped without `finish` or `abandon` (an early error
/// return while the hooks start) is an orderly end, not an observer
/// death: nothing is swept, and the watchdog is reaped.
#[test]
fn a_dropped_watchdog_ends_in_order_and_is_reaped() {
    let mut member = stopped_sleep();
    let (_root, tree) = listed_tree(&[member.id()]);
    let watchdog = Watchdog::start(&WatchdogLauncher::TestHarness, &tree, 0).unwrap();
    let watchdog_pid = watchdog.pid();
    drop(watchdog);
    assert!(
        !resumes_within(member.id(), Duration::from_millis(200)),
        "no sweep resumed the member"
    );
    assert!(
        !Path::new(&format!("/proc/{watchdog_pid}")).exists(),
        "the watchdog exited and was reaped"
    );
    let _ = member.kill();
    let _ = member.wait();
}

/// A process whose main thread exited while another thread lives is
/// still stopped (its leader reads `Z`): the sweep must see it.
#[test]
fn a_stopped_process_with_an_exited_leader_reads_stopped() {
    let mut child = std::process::Command::new("python3")
        .args([
            "-c",
            "import threading, time, ctypes\n\
                 threading.Thread(target=time.sleep, args=(30,)).start()\n\
                 ctypes.CDLL(None).pthread_exit(None)\n",
        ])
        .die_with_parent()
        .spawn()
        .expect("python3 for the exited-leader fixture");
    let pid = child.id();
    let leader_gone = (0..500).any(|_| {
        std::thread::sleep(Duration::from_millis(5));
        crate::discovery::pause::read_task_states(pid)
            .is_ok_and(|states| states.get(&pid) == Some(&b'Z') && states.len() >= 2)
    });
    assert!(leader_gone, "the leader exited while a thread lives");
    // SAFETY: signals our own child.
    unsafe {
        libc::kill(pid as i32, libc::SIGSTOP);
    }
    let stopped = (0..500).any(|_| {
        std::thread::sleep(Duration::from_millis(2));
        process_stopped(pid)
    });
    let _ = child.kill();
    let _ = child.wait();
    assert!(stopped, "a stopped thread group reads stopped");
}

/// The watchdog needs only `CAP_KILL_BIT` (a `--user` member runs under
/// another uid) and never gains privilege: no new privileges.
#[test]
fn the_watchdog_runs_without_new_privileges() {
    let (_root, tree) = listed_tree(&[]);
    let watchdog = Watchdog::start(&WatchdogLauncher::TestHarness, &tree, 0).unwrap();
    // The harness runs `watchdog_main` on a test thread (capabilities
    // and no-new-privileges are per thread); the observer's own
    // watchdog runs it on its only thread. Read the thread that ran it.
    let tasks: Vec<String> = std::fs::read_dir(format!("/proc/{}/task", watchdog.pid()))
        .unwrap()
        .flatten()
        .filter_map(|task| std::fs::read_to_string(task.path().join("status")).ok())
        .collect();
    watchdog.finish();
    let field = |status: &str, name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
            .unwrap_or_default()
            .to_string()
    };
    let guarded: Vec<&String> = tasks
        .iter()
        .filter(|status| field(status, "NoNewPrivs:") == "1")
        .collect();
    assert!(
        !guarded.is_empty(),
        "no task without new privileges: {tasks:?}"
    );
    for status in guarded {
        let effective = u64::from_str_radix(&field(status, "CapEff:"), 16).unwrap();
        assert_eq!(
            effective & !(1u64 << CAP_KILL_BIT),
            0,
            "CapEff {effective:x} beyond CAP_KILL_BIT"
        );
    }
}

/// An abandoned watchdog sweeps past the observer's bounded wait; it
/// is still reaped when its sweeps end (no zombie until the observer
/// exits).
#[test]
fn an_abandoned_watchdog_is_reaped_after_its_sweeps() {
    let mut member = stopped_sleep();
    let (_root, tree) = listed_tree(&[member.id()]);
    let watchdog = Watchdog::start(&WatchdogLauncher::TestHarness, &tree, 0).unwrap();
    let watchdog_pid = watchdog.pid();
    watchdog.abandon();
    assert!(
        resumes_within(member.id(), Duration::from_secs(2)),
        "the sweep resumes the member"
    );
    let end = std::time::Instant::now() + Duration::from_secs(4);
    while Path::new(&format!("/proc/{watchdog_pid}")).exists() && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !Path::new(&format!("/proc/{watchdog_pid}")).exists(),
        "the abandoned watchdog was reaped"
    );
    let _ = member.kill();
    let _ = member.wait();
}

/// After an observer death the sweep resumes stopped members but
/// never the exempt direct child (held by the pause chain, resumed by
/// its own death signal).
#[test]
fn the_sweep_never_signals_the_exempt_direct_child() {
    let mut direct = stopped_sleep();
    let mut member = stopped_sleep();
    let (_root, tree) = listed_tree(&[direct.id(), member.id()]);
    let watchdog = Watchdog::start(&WatchdogLauncher::TestHarness, &tree, direct.id()).unwrap();
    watchdog.abandon();
    assert!(
        resumes_within(member.id(), Duration::from_secs(2)),
        "the member resumes"
    );
    assert!(
        !resumes_within(direct.id(), Duration::from_millis(100)),
        "the direct child stays held"
    );
    for child in [&mut direct, &mut member] {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[test]
fn stopped_state_reads_from_stat() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(!process_stopped(pid));
    // SAFETY: signals our own child.
    unsafe {
        libc::kill(pid as i32, libc::SIGSTOP);
    }
    let mut stopped = false;
    for _ in 0..500 {
        if process_stopped(pid) {
            stopped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(stopped);
    let _ = child.kill();
    let _ = child.wait();
}

/// A stopped process outside the run tree is never signalled; one
/// inside it (the test's own cgroup stands in as the run tree)
/// resumes.
#[test]
fn only_a_stopped_member_of_the_run_tree_resumes() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let Some(relative) = scopekit_procfs::cgroup::cgroup_v2_relative(&own) else {
        panic!("no cgroup v2 line for the test process: {own:?}");
    };
    let root = Path::new("/sys/fs/cgroup");
    let ours = RunTree {
        cgroup_root: root.to_path_buf(),
        run_cgroup: root.join(relative),
    };
    let elsewhere = RunTree {
        cgroup_root: root.to_path_buf(),
        run_cgroup: root.join("p11scope-no-such-run-group"),
    };
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    // SAFETY: signals our own child.
    unsafe {
        libc::kill(pid as i32, libc::SIGSTOP);
    }
    while !process_stopped(pid) {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!resume_if_stopped_member(pid, &elsewhere));
    assert!(process_stopped(pid), "a non-member stays as it was");
    assert!(resume_if_stopped_member(pid, &ours));
    let mut resumed = false;
    for _ in 0..500 {
        if !process_stopped(pid) {
            resumed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(resumed, "the member resumes");
    assert!(
        !resume_if_stopped_member(pid, &ours),
        "a running member is not signalled"
    );
    let _ = child.kill();
    let _ = child.wait();
}

/// B2: the bounded child wait gives up after `EXIT_WAIT` instead of
/// waiting out a live child (it would hang 30 s without the bound).
/// The elapsed pins the bound from both sides.
#[test]
fn reap_child_gives_up_after_its_bound_on_a_live_child() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let reaped = reap_child(&mut child);
    let elapsed = start.elapsed();
    assert!(!reaped, "a live child is not reaped");
    assert!(
        elapsed >= EXIT_WAIT,
        "the wait honors the bound ({elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the wait stays bounded ({elapsed:?})"
    );
    let _ = child.kill();
    let _ = child.wait();
}

/// B2: background-reaping never blocks the caller: it returns while
/// the child is still alive (a blocking wait could only return after
/// the exit). The kill then lets the background thread reap.
#[test]
fn spawn_background_reap_returns_while_the_child_still_runs() {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    spawn_background_reap(Watchdog { child, alive: None });
    // SAFETY: signals our own child with the null signal (a liveness
    // probe, no delivery).
    let alive = unsafe { libc::kill(pid as libc::c_int, 0) } == 0;
    assert!(alive, "the helper returned without waiting out the child");
    // SAFETY: signals our own child; the background thread reaps it.
    unsafe {
        libc::kill(pid as libc::c_int, libc::SIGKILL);
    }
}

/// B2: a failed reap-thread spawn is a reported `false`, never a panic
/// and never a hang: the caller returns promptly with the child still
/// alive, and the dropped handle leaves the documented zombie corner.
#[test]
fn spawn_background_reap_reports_a_spawn_failure_without_a_panic_or_a_hang() {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    let start = std::time::Instant::now();
    let armed =
        reap_spawn_test::fail_next(|| spawn_background_reap(Watchdog { child, alive: None }));
    let elapsed = start.elapsed();
    assert!(!armed, "an injected spawn failure disarms the reap");
    assert!(
        elapsed < Duration::from_secs(10),
        "the failure path stays prompt ({elapsed:?})"
    );
    // SAFETY: signals our own child with the null signal (a liveness
    // probe, no delivery).
    let alive = unsafe { libc::kill(pid as libc::c_int, 0) } == 0;
    assert!(alive, "the helper returned without waiting out the child");
    // No background thread reaps on the failure path: the kill leaves
    // the documented zombie until the test process exits.
    // SAFETY: signals our own child.
    unsafe {
        libc::kill(pid as libc::c_int, libc::SIGKILL);
    }
}
