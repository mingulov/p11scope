//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that starts, signals, reaps and ends processes.
//!
//! The wrappers return the raw libc value, so `errno` is still the call's own
//! when the caller reads it.

#![allow(clippy::disallowed_methods)] // The owner.
use std::ffi::OsStr;
use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

#[inline]
pub(crate) fn command(program: impl AsRef<OsStr>) -> Command {
    Command::new(program)
}

/// # Safety
///
/// The child of a multi-threaded process may only make async-signal-safe
/// calls until it execs or ends.
pub(crate) unsafe fn fork() -> libc::pid_t {
    // SAFETY: the caller keeps the child to async-signal-safe calls.
    unsafe { libc::fork() }
}

/// Forks a helper of p11scope itself, which is no program of the machine.
///
/// # Safety
///
/// As [`fork`].
pub(crate) unsafe fn fork_helper() -> libc::pid_t {
    let forked = crate::attach::monotonic_ns().unwrap_or(0);
    // SAFETY: the caller's contract.
    let pid = unsafe { fork() };
    if pid > 0 {
        p11scope_unseen::helper_forked(pid as u32, forked);
    }
    pid
}

#[inline]
pub(crate) fn kill(pid: libc::pid_t, signal: libc::c_int) -> libc::c_int {
    // SAFETY: `kill(2)` takes two integers and touches no memory.
    unsafe { libc::kill(pid, signal) }
}

/// # Safety
///
/// `status` is null or valid for a write.
pub(crate) unsafe fn waitpid(
    pid: libc::pid_t,
    status: *mut libc::c_int,
    options: libc::c_int,
) -> libc::pid_t {
    // SAFETY: the caller's `status` contract.
    let reaped = unsafe { libc::waitpid(pid, status, options) };
    // With SIGCHLD ignored the kernel collects the child itself.
    let collected = reaped > 0
        || (reaped < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD));
    if collected {
        p11scope_unseen::child_collected(pid as u32, crate::attach::monotonic_ns);
        if reaped < 0 {
            // SAFETY: writes this thread's `errno`, which the caller reads.
            unsafe { *libc::__errno_location() = libc::ECHILD };
        }
    }
    reaped
}

/// # Safety
///
/// `info` is valid for a write.
#[inline]
pub(crate) unsafe fn waitid(
    idtype: libc::idtype_t,
    id: libc::id_t,
    info: *mut libc::siginfo_t,
    options: libc::c_int,
) -> libc::c_int {
    // SAFETY: the caller's `info` contract.
    unsafe { libc::waitid(idtype, id, info, options) }
}

/// Ends a forked child at once: no destructors, no `atexit`, no flushing.
#[inline]
pub(crate) fn exit_child(code: libc::c_int) -> ! {
    // SAFETY: `_exit(2)` takes an integer and does not return.
    unsafe { libc::_exit(code) }
}

/// Polls `step` every `interval` until it answers, or `None` once `deadline`
/// has passed. `step` runs at least once; the caller says what a missed
/// deadline means.
pub(crate) fn poll_until<T>(
    deadline: Instant,
    interval: Duration,
    mut step: impl FnMut() -> Option<T>,
) -> Option<T> {
    loop {
        if let Some(answer) = step() {
            return Some(answer);
        }
        if crate::clock::now() >= deadline {
            return None;
        }
        crate::clock::sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_is_one_until_it_is_reaped() {
        // SAFETY: the child only ends.
        let pid = unsafe { fork_helper() };
        assert!(pid >= 0);
        if pid == 0 {
            exit_child(0);
        }
        assert!(p11scope_unseen::is_helper(pid as u32));
        // SAFETY: no status is asked for.
        assert_eq!(unsafe { waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        assert!(!p11scope_unseen::is_helper(pid as u32));
    }

    #[test]
    fn a_plain_fork_is_no_helper() {
        // SAFETY: the child only ends.
        let pid = unsafe { fork() };
        if pid == 0 {
            exit_child(0);
        }
        let marked = p11scope_unseen::is_helper(pid as u32);
        // SAFETY: no status is asked for.
        unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
        assert!(!marked, "the command of `run` is forked here too");
    }
}
