//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What a pin knows about its process.

use crate::pidfd::*;
use crate::pin::*;
use crate::stat_readers::*;
use crate::test_support::{DieWithParent as _, SleepChild, compiled_sleeper, live_pin_and_child};
use std::cell::Cell;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::process::ExitStatusExt as _;
use std::process::Command;
use std::time::{Duration, Instant};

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
fn leader_exit_probe_real_single_thread_and_fallback_stay_unresolved_until_exit() {
    use crate::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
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
    use crate::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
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

/// A process chooses its own name, and it need not be UTF-8. Such a
/// process keeps its start time, liveness, zombie verdict, parent and
/// thread group: nothing about it may become unreadable.
#[test]
fn a_name_that_is_not_utf8_hides_nothing_about_the_process() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    // The kernel takes comm from the basename of the executed path.
    let link = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"sl\xff\xfeep"));
    std::os::unix::fs::symlink(compiled_sleeper(dir.path()), &link).unwrap();
    let mut child = Command::new(&link).die_with_parent().spawn().unwrap();
    let pid = child.id();
    let raw = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
    assert!(std::str::from_utf8(&raw).is_err(), "fixture name is UTF-8");

    let start = process_start_time(pid).unwrap();
    assert_eq!(
        process_stat_pair(pid),
        (Some(start), Some(std::process::id()))
    );
    assert!(leader_stat_live(pid));
    assert!(!process_is_zombie(pid));
    assert_eq!(tgid_of(pid), Some(pid));
    let pin = PidPin::open(pid).unwrap();
    assert_eq!(pin.start_time(), Some(start));

    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_zombie(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(generation_dead(pid), "the killed child is unreaped");
    child.wait().unwrap();
    assert!(generation_dead(pid));
}

#[test]
fn a_thread_reads_as_its_leaders_group() {
    let leader = std::process::id();
    assert_eq!(tgid_of(leader), Some(leader));
    let held = std::thread::spawn(move || {
        // SAFETY: `gettid` takes no arguments and cannot fail.
        let thread = unsafe { libc::gettid() } as u32;
        (thread, tgid_of(thread))
    })
    .join()
    .expect("the thread reads its own group");
    assert_ne!(held.0, leader);
    assert_eq!(held.1, Some(leader), "thread {}", held.0);
}
