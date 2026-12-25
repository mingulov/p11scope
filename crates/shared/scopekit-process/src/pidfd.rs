//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;
use scopekit_heldfile::{TRANSIENT_PROBE_RETRIES, is_transient_probe_error};

/// The `Tgid` of `pid` from `/proc/<pid>/status`: the pid of its
/// thread-group leader. `None` when unreadable or malformed — callers
/// fail closed.
pub(crate) fn tgid_of(pid: u32) -> Option<u32> {
    let status = scopekit_procfs::status::read_status_path(format!("/proc/{pid}/status")).ok()?;
    scopekit_procfs::status::status_tgid(&status).ok()
}

/// A descriptor of the process that holds `pid` now.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: Linux pidfd_open syscall takes scalar pid/flags and returns a new fd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful syscall returned a uniquely owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub fn pidfd_ready(fd: &OwnedFd) -> io::Result<bool> {
    pidfd_ready_with_timeout(fd, 0)
}

pub(crate) fn pidfd_ready_with_timeout(fd: &OwnedFd, timeout_ms: i32) -> io::Result<bool> {
    pidfd_poll_retry_with(timeout_ms, crate::clock::now, |timeout| {
        poll_pidfd_once(fd.as_fd(), timeout)
    })
}

/// Whether the task a pidfd pins has exited: a pidfd becomes readable
/// exactly when its task terminates. A poll that fails proves no exit.
pub fn pidfd_exited(pidfd: BorrowedFd<'_>) -> bool {
    pidfd_poll_retry_with(0, crate::clock::now, |timeout| {
        poll_pidfd_once(pidfd, timeout)
    })
    .unwrap_or(false)
}

/// The number of the task a pidfd pins, from its fdinfo, so it cannot name
/// a process that took the number later. A task that was collected reads
/// `Pid: -1`, which is no number: `None`.
pub fn pid_of_pidfd(pidfd: BorrowedFd<'_>) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    scopekit_procfs::fdinfo::fdinfo_pid(&text).ok()
}

/// Retries an interrupted pidfd readiness poll, preserving the caller's
/// timeout: a non-blocking probe (0) and an infinite wait (negative)
/// retry the same timeout, while a finite wait retries against a
/// deadline, so signals can never stretch it into an infinite one.
/// `Interrupted` retries unbounded; transient pressure retries bounded;
/// any other failure propagates unchanged.
pub(crate) fn pidfd_poll_retry_with(
    timeout_ms: i32,
    mut now: impl FnMut() -> std::time::Instant,
    mut poll: impl FnMut(i32) -> io::Result<bool>,
) -> io::Result<bool> {
    // Interruption retries unbounded (a signal is always safe to ride
    // through); pressure retries are defensive-only (a single-pidfd poll
    // cannot return ENOMEM) and bounded, so a persistently refusing
    // kernel stays fail-fast instead of hanging liveness itself.
    let mut transient_retries = 0;
    if timeout_ms <= 0 {
        loop {
            match poll(timeout_ms) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if is_transient_probe_error(&error)
                        && transient_retries < TRANSIENT_PROBE_RETRIES =>
                {
                    transient_retries += 1;
                    std::thread::yield_now();
                    continue;
                }
                result => return result,
            }
        }
    }
    let start = now();
    let deadline = start
        .checked_add(std::time::Duration::from_millis(timeout_ms as u64))
        .unwrap_or(start);
    loop {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let remaining_ms = remaining
            .as_millis()
            .max(1)
            .min(u128::from(i32::MAX as u32)) as i32;
        match poll(remaining_ms) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if is_transient_probe_error(&error)
                    && transient_retries < TRANSIENT_PROBE_RETRIES =>
            {
                transient_retries += 1;
                std::thread::yield_now();
                continue;
            }
            result => return result,
        }
    }
}

pub(crate) fn poll_pidfd_once(fd: BorrowedFd<'_>, timeout_ms: i32) -> io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd and a finite or conventional infinite timeout.
    let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if pollfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        Err(io::Error::other(format!(
            "original pidfd poll failed: revents={:#x}",
            pollfd.revents
        )))
    } else {
        Ok(result > 0 && pollfd.revents & libc::POLLIN != 0)
    }
}

pub(crate) fn pidfd_send_signal(fd: &OwnedFd, signal: i32) -> io::Result<()> {
    // SAFETY: fd is the retained pidfd; siginfo is null and flags are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether this pid names no process at all right now. It is the only exit
/// proof available for a generation that was never pinned: a pid that still
/// answers is not proven gone — it may even have been reused — so a caller
/// that cannot prove the end keeps its loss.
pub fn generation_gone(pid: u32) -> bool {
    gone_from(process_start_time(pid))
}

/// True when `pid` provably names no process at all: a `kill(pid, 0)`
/// that answers `ESRCH`. Unlike `/proc` reads this channel is
/// unaffected by `hidepid` mounts, so it proves an exit where
/// `/proc` `ENOENT` is ambiguous. Anything else answers false: a
/// live pid (signal delivered or `EPERM`), a zombie (still answers),
/// an unrepresentable pid, or an unexpected error. Only `ESRCH` is
/// proof, never the absence of a `/proc` entry. The caller must pass
/// a TGID: a non-leader TID answers `ESRCH` once its thread is
/// reaped while the group lives ([`PidPin::open`] refuses TID views).
pub fn process_proven_exited(pid: u32) -> bool {
    // `kill` takes a `pid_t`: convert exactly, never wrapping — a
    // negative `pid_t` would address a process GROUP. Zero addresses
    // the caller's own group, so it proves nothing either.
    let Ok(target) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if target <= 0 {
        return false;
    }
    // SAFETY: signal 0 only asks.
    if unsafe { libc::kill(target, 0) } == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}
