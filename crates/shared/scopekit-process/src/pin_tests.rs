//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What a pin knows about its process.

use crate::generation_probe_test::work_of;
use crate::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
use crate::life::*;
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

/// End to end over a real child, under each kind of pin: it runs, it has
/// finished and nobody collected it, it is collected. The start time of
/// another process under the number is an end as well.
#[test]
fn life_follows_a_real_child_to_its_end() {
    let (pin, mut child) = live_pin_and_child();
    let by_start = PidPin::test_pidfd_fallback(pin.pid(), pin.start_time());
    for pin in [&pin, &by_start] {
        assert_eq!(pin.life(), Life::Runs);
        assert_eq!(pin.life_metered(&mut || true), Some(Life::Runs));
        assert!(pin.still_the_same());
        assert_eq!(pin.original_exited(), Ok(false));
    }
    child.0.kill().expect("stop the child");
    assert!(pin.wait_ready(Some(Duration::from_secs(10))).unwrap());
    for collected in [false, true] {
        if collected {
            child.0.wait().expect("collect the child");
        }
        for pin in [&pin, &by_start] {
            let what = (pin.has_pidfd(), collected);
            let lives = [pin.life(), pin.life_metered(&mut || true).unwrap()];
            for life in lives {
                let Life::Ended(proof) = life else {
                    panic!("{what:?}: {life:?}");
                };
                assert_eq!(proof.by_pidfd(), pin.has_pidfd());
                assert!(!proof.number_taken_again(), "{what:?}");
            }
            assert!(!pin.still_the_same());
            assert_eq!(pin.original_exited(), Ok(true));
        }
    }

    let own = std::process::id();
    let another = PidPin::test_pidfd_fallback(own, Some(u64::MAX));
    assert!(matches!(another.life(), Life::Ended(proof) if proof.number_taken_again()));
    let never = PidPin::test_pidfd_fallback(1_000_000_000, Some(1));
    assert!(matches!(never.life(), Life::Ended(_)));
    let unnamed = PidPin::test_pidfd_fallback(own, None);
    assert_eq!(
        unnamed.original_exited(),
        Err("fallback process pin has no start time".to_string())
    );
}

/// Spent work proves nothing, but a proof that is asked for after its caller's
/// deadline has work of its own: an end seen late is no lost observation.
#[test]
fn a_late_question_still_sees_the_end_and_spent_work_sees_nothing() {
    let (pin, mut child) = live_pin_and_child();
    let by_start = PidPin::test_pidfd_fallback(pin.pid(), pin.start_time());
    let late = || LeaderExitReadBudget::for_final_exit_proof(Some(1));
    let spent = || LeaderExitReadBudget::for_test(0);
    assert_eq!(pin.life_within(&mut late()), Life::Runs);
    let (first, work) = work_of(|| pin.life_within_asking_first(&mut late()));
    assert_eq!(first, Life::Runs);
    let (_, plain) = work_of(|| pin.life_within(&mut late()));
    assert_eq!(work, plain, "asking first costs no look more");
    assert!(matches!(
        pin.life_within_asking_first(&mut spent()),
        Life::Unknown(_)
    ));
    child.0.kill().unwrap();
    assert!(pin.wait_ready(Some(Duration::from_secs(10))).unwrap());
    assert!(matches!(pin.life_within(&mut late()), Life::Ended(_)));
    assert!(matches!(pin.life_within(&mut spent()), Life::Unknown(_)));
    // A ready pidfd needs no work to be believed; a quiet one proves nothing.
    assert!(matches!(
        pin.life_within_asking_first(&mut spent()),
        Life::Ended(_)
    ));
    assert!(matches!(
        by_start.life_within(&mut late()),
        Life::Unknown(_)
    ));
    child.0.wait().unwrap();
    assert!(matches!(pin.life_within(&mut late()), Life::Ended(_)));
    assert!(matches!(pin.life_within(&mut spent()), Life::Unknown(_)));
    assert!(matches!(by_start.life_within(&mut late()), Life::Ended(_)));
}

/// A finished main thread is no end while another thread goes on, under
/// neither kind of pin; it is the other question.
#[test]
fn a_finished_main_thread_is_not_the_end() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("leaver.c");
    let executable = dir.path().join("leaver");
    std::fs::write(
        &source,
        r#"
#include <pthread.h>
#include <unistd.h>
static void *stays(void *unused) {
    (void)unused;
    for (;;) pause();
    return 0;
}
int main(void) {
    pthread_t thread;
    char go;
    if (pthread_create(&thread, 0, stays, 0) != 0) return 2;
    if (read(0, &go, 1) != 1) return 3;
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
    let mut command = Command::new(&executable);
    command
        .stdin(std::process::Stdio::piped())
        .die_with_parent();
    let mut child = SleepChild(command.spawn().unwrap());
    let pin = PidPin::open(child.0.id()).unwrap();
    assert!(!pin.main_thread_gone(), "its main thread waits to be told");

    std::io::Write::write_all(child.0.stdin.as_mut().unwrap(), b"x").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pin.main_thread_gone() {
        assert!(Instant::now() < deadline, "its main thread did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    let by_start = PidPin::test_pidfd_fallback(pin.pid(), pin.start_time());
    for pin in [&pin, &by_start] {
        assert_eq!(pin.life(), Life::Runs);
        assert_eq!(pin.original_exited(), Ok(false));
    }
    let another = PidPin::test_pidfd_fallback(pin.pid(), Some(u64::MAX));
    assert!(
        !another.main_thread_gone(),
        "the main thread of another process"
    );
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
        while !pin.main_thread_gone() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            pin.main_thread_gone(),
            "fixture reaches the real zombie-leader boundary"
        );
        assert_eq!(
            pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::LiveNonleader,
            "two_workers={two}"
        );
        assert_eq!(pin.original_exited(), Ok(false));
        let by_start = PidPin::test_pidfd_fallback(pin.pid(), pin.start_time());
        for pin in [&pin, &by_start] {
            assert_eq!(pin.life(), Life::Runs, "two_workers={two}");
            assert!(pin.main_thread_gone());
        }
    }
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
    assert!(matches!(look(pid), Look::Held(stat) if !stat.dead()));
    assert_eq!(tgid_of(pid), Some(pid));
    let pin = PidPin::open(pid).unwrap();
    assert_eq!(pin.start_time(), Some(start));

    child.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !look(pid).gone() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!look(pid).is_free(), "the killed child is unreaped");
    assert!(look(pid).gone());
    child.wait().unwrap();
    assert!(look(pid).is_free());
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

/// Who holds one number, for readings that are taken one after another.
struct Number {
    /// The start time of the process that holds it now.
    holder: Cell<u64>,
    reads: Cell<u32>,
    /// After which reading the holder ends, is collected, and a new process
    /// takes the number. `0`: before the first.
    changes_after: u32,
}

impl Number {
    fn new(changes_after: u32) -> Self {
        let number = Self {
            holder: Cell::new(100),
            reads: Cell::new(0),
            changes_after,
        };
        if changes_after == 0 {
            number.holder.set(200);
        }
        number
    }

    fn read<T>(&self, reading: impl FnOnce(u64) -> T) -> T {
        let value = reading(self.holder.get());
        self.reads.set(self.reads.get() + 1);
        if self.reads.get() == self.changes_after {
            self.holder.set(200);
        }
        value
    }
}

/// The pidfd (named here by the start time of the process behind it) and the
/// start time must be of one process, wherever the number changes hands.
#[test]
fn a_number_that_changes_hands_while_it_is_pinned_is_refused() {
    let pin = |number: &Number| {
        open_readings(
            || number.read(Ok::<u64, io::Error>),
            || number.read(Ok::<u64, io::Error>),
            |pidfd| number.read(|holder| holder == *pidfd),
        )
    };
    for (changes_after, expected) in [
        (0, Some((Some(200), Some(200)))),
        (1, None),
        (2, None),
        (3, Some((Some(100), Some(100)))),
    ] {
        assert_eq!(
            pin(&Number::new(changes_after)),
            expected,
            "the number changed hands after reading {changes_after}"
        );
    }
}

/// Without a pidfd the start time alone stands, as before; an unread start
/// time beside a held pidfd stays unknown.
#[test]
fn readings_that_fail_leave_what_the_others_say() {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    assert_eq!(
        open_readings::<u64>(|| Err(denied()), || Ok(100), |_| unreachable!()),
        Some((None, Some(100)))
    );
    assert_eq!(
        open_readings(|| Ok(7u64), || Err(denied()), |_| true),
        Some((Some(7), None))
    );
    assert_eq!(
        open_readings::<u64>(|| Err(denied()), || Err(denied()), |_| unreachable!()),
        Some((None, None))
    );
}

/// A process that ended and that nobody has collected still holds its number,
/// so it can be pinned as before; once collected it cannot.
#[test]
fn a_finished_uncollected_process_still_pins_with_its_start_time() {
    let mut child = SleepChild(
        Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a child to end"),
    );
    let pid = child.0.id();
    let start = process_start_time(pid).expect("the child's start time");
    let held = PidPin::open(pid).expect("pin the live child");
    child.0.kill().expect("end the child");
    assert!(held.wait_ready(Some(Duration::from_secs(10))).unwrap());
    assert!(held.main_thread_gone(), "the child is not collected yet");
    let pin = PidPin::open(pid).expect("an uncollected process can be pinned");
    assert_eq!(pin.start_time(), Some(start));
    assert_eq!(
        pin.id().map(|id| (id.number(), id.start_time())),
        Some((pid, start))
    );
    assert_eq!(pin.original_exited(), Ok(true));
    let pidfd = pidfd_open(pid).expect("a pidfd of the uncollected child");
    child.0.wait().expect("collect the child");
    assert_eq!(
        pid_of_pidfd(pidfd.as_fd()),
        None,
        "a collected process has no number"
    );
}

/// A child that owns a lot of page cache and exits when its stdin closes:
/// the kernel frees those pages after the child is past its last
/// instruction and before its pidfd is ready.
fn slow_to_finish() -> (PidPin, libc::pid_t, std::os::fd::OwnedFd) {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let pipe = || {
        let mut ends = [0; 2];
        // SAFETY: room for two descriptors.
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // SAFETY: both are new and owned here.
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
    };
    let (gate_read, gate_write) = pipe();
    let (ready_read, ready_write) = pipe();
    // SAFETY: the child makes only raw system calls until `_exit`.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork");
    if child == 0 {
        // SAFETY: as above; the descriptors are the child's own copies.
        unsafe {
            libc::close(gate_write.as_raw_fd());
            let file = libc::memfd_create(c"slow-exit".as_ptr(), 0);
            if file < 0 || libc::fallocate(file, 0, 0, 256 << 20) != 0 {
                libc::_exit(2);
            }
            libc::write(ready_write.as_raw_fd(), b"R".as_ptr().cast(), 1);
            let mut byte = 0u8;
            libc::read(gate_read.as_raw_fd(), (&raw mut byte).cast(), 1);
            libc::_exit(0);
        }
    }
    drop((gate_read, ready_write));
    let mut byte = [0u8; 1];
    assert_eq!(
        std::io::Read::read(&mut std::fs::File::from(ready_read), &mut byte).unwrap(),
        1,
        "the child could not set up"
    );
    (PidPin::open(child as u32).unwrap(), child, gate_write)
}

/// Two facts about a program that ends. With one thread left, and that one in
/// `do_exit`, it runs no more. The kernel is still taking it down, so records
/// about it can still come: only the pidfd, or every thread past its last
/// instruction, says that it sends no more.
#[test]
fn a_sole_thread_in_do_exit_runs_no_more_but_can_still_send() {
    for _ in 0..5 {
        let (pin, child, gate) = slow_to_finish();
        assert!(pin.pidfd().is_ok(), "the proof needs a pidfd pin");
        let work = || LeaderExitReadBudget::for_test(512);
        assert!(!pin.sole_thread_is_leaving(&mut work()));
        drop(gate);
        let mut seen = false;
        while pin.original_exited() == Ok(false) {
            let leaving = pin.sole_thread_is_leaving(&mut work());
            let life = pin.life_within(&mut work());
            let observed = pin.leader_exit_observation(&mut work());
            // All were read while the pidfd was still quiet. A zombie leader
            // is past its last instruction: then it sends no more either.
            if leaving
                && pin.original_exited() == Ok(false)
                && matches!(look(child as u32), Look::Held(stat) if !stat.dead())
            {
                assert_eq!(life, Life::Runs);
                assert_ne!(observed, LeaderExitObservation::GroupExited);
                seen = true;
                break;
            }
        }
        // SAFETY: our own child, not yet collected.
        unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
        if seen {
            return;
        }
    }
    panic!("never seen leaving while the pidfd was quiet");
}
