//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one place that starts, signals, reaps and ends processes.
//!
//! The wrappers return the raw libc value, so `errno` is still the call's own
//! when the caller reads it.

#![allow(clippy::disallowed_methods)] // The owner.
#![allow(dead_code)] // Callers move here cell by cell.

use std::ffi::OsStr;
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
#[inline]
pub(crate) unsafe fn fork() -> libc::pid_t {
    // SAFETY: the caller keeps the child to async-signal-safe calls.
    unsafe { libc::fork() }
}

#[inline]
pub(crate) fn kill(pid: libc::pid_t, signal: libc::c_int) -> libc::c_int {
    // SAFETY: `kill(2)` takes two integers and touches no memory.
    unsafe { libc::kill(pid, signal) }
}

/// # Safety
///
/// `status` is null or valid for a write.
#[inline]
pub(crate) unsafe fn waitpid(
    pid: libc::pid_t,
    status: *mut libc::c_int,
    options: libc::c_int,
) -> libc::pid_t {
    // SAFETY: the caller's `status` contract.
    unsafe { libc::waitpid(pid, status, options) }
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

/// Ends this process without running destructors.
#[allow(dead_code)] // No library caller today; `main.rs` exits for itself.
#[inline]
pub(crate) fn exit(code: i32) -> ! {
    std::process::exit(code)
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
