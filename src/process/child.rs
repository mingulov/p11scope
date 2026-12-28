//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that starts, signals, reaps and ends processes.
//!
//! The wrappers return the raw libc value, so `errno` is still the call's own
//! when the caller reads it.

#![allow(clippy::disallowed_methods)] // The owner.
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[inline]
pub(crate) fn command(program: impl AsRef<OsStr>) -> Command {
    Command::new(program)
}

/// The forked helpers of p11scope itself, a few in a run: when each was
/// forked and, once reaped, when that was.
static HELPERS: Mutex<BTreeMap<u32, (u64, Option<u64>)>> = Mutex::new(BTreeMap::new());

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
        let mut helpers = HELPERS.lock().unwrap_or_else(PoisonError::into_inner);
        helpers.insert(pid as u32, (forked, None));
    }
    pid
}

/// Whether `pid` was a helper of p11scope at `at`, or is one now. Its number
/// can go to another program once it was reaped.
pub(crate) fn is_helper(pid: u32, at: Option<u64>) -> bool {
    let helpers = HELPERS.lock().unwrap_or_else(PoisonError::into_inner);
    helpers
        .get(&pid)
        .is_some_and(|(forked, reaped)| match (at, reaped) {
            (Some(at), Some(reaped)) => (*forked..=*reaped).contains(&at),
            (Some(at), None) => at >= *forked,
            (None, reaped) => reaped.is_none(),
        })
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
        let mut helpers = HELPERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, at @ None)) = helpers.get_mut(&(pid as u32)) {
            *at = crate::attach::monotonic_ns();
        }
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
        let before = crate::attach::monotonic_ns();
        // SAFETY: the child only ends.
        let pid = unsafe { fork_helper() };
        assert!(pid >= 0);
        if pid == 0 {
            exit_child(0);
        }
        let helper = pid as u32;
        assert!(is_helper(helper, None));
        assert!(!is_helper(helper, before.map(|before| before - 1)));
        let running = crate::attach::monotonic_ns();
        // SAFETY: no status is asked for.
        assert_eq!(unsafe { waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        assert!(is_helper(helper, running));
        assert!(!is_helper(helper, None));
        assert!(!is_helper(helper, crate::attach::monotonic_ns()));
        assert!(!is_helper(std::process::id(), None));
    }

    #[test]
    fn a_plain_fork_is_no_helper() {
        // SAFETY: the child only ends.
        let pid = unsafe { fork() };
        if pid == 0 {
            exit_child(0);
        }
        let marked = is_helper(pid as u32, None);
        // SAFETY: no status is asked for.
        unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
        assert!(!marked, "the command of `run` is forked here too");
    }
}
