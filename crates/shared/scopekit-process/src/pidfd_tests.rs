//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The pidfd probes and the waits on them.

use crate::pidfd::*;
use crate::pin::*;
use crate::test_support::live_pin_and_child;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    assert!(proc_generation_exited(10, Err(io::Error::from(io::ErrorKind::NotFound)),).unwrap());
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
    assert_eq!(calls.get(), scopekit_heldfile::TRANSIENT_PROBE_RETRIES + 1);
}
