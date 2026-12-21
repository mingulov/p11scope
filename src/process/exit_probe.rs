//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;

pub(crate) fn raise_nofile() -> io::Result<usize> {
    scopekit_hostenv::fd::raise_nofile()
}

/// The `Tgid` of `pid` from `/proc/<pid>/status`: the pid of its
/// thread-group leader. `None` when unreadable or malformed — callers
/// fail closed.
pub(super) fn tgid_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    scopekit_procfs::status::status_tgid(&status).ok()
}

pub(super) fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: Linux pidfd_open syscall takes scalar pid/flags and returns a new fd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful syscall returned a uniquely owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub(super) fn pidfd_ready(fd: &OwnedFd) -> io::Result<bool> {
    pidfd_ready_with_timeout(fd, 0)
}

pub(super) fn pidfd_ready_with_timeout(fd: &OwnedFd, timeout_ms: i32) -> io::Result<bool> {
    pidfd_poll_retry_with(timeout_ms, std::time::Instant::now, |timeout| {
        poll_pidfd_once(fd, timeout)
    })
}

/// Bounded retries across transient kernel refusals of a fail-fast probe
/// (a pidfd poll, a rooted open). `EAGAIN`/`EINTR` are
/// "try again" signals and `ENOMEM` clears when transient pressure passes;
/// anything else — including a genuinely missing process — reports at once.
/// The bound keeps a persistently refusing kernel fail-fast.
pub(crate) const TRANSIENT_PROBE_RETRIES: u32 = 64;

/// Whether this probe error is worth one more attempt: transient
/// scheduling or allocation pressure, or signal delivery — never a
/// verdict about the process or file itself.
pub(crate) fn is_transient_probe_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::OutOfMemory
    )
}

/// Retries an interrupted pidfd readiness poll, preserving the caller's
/// timeout: a non-blocking probe (0) and an infinite wait (negative)
/// retry the same timeout, while a finite wait retries against a
/// deadline, so signals can never stretch it into an infinite one.
/// `Interrupted` retries unbounded; transient pressure retries bounded;
/// any other failure propagates unchanged.
pub(super) fn pidfd_poll_retry_with(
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

pub(super) fn poll_pidfd_once(fd: &OwnedFd, timeout_ms: i32) -> io::Result<bool> {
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

pub(super) fn pidfd_send_signal(fd: &OwnedFd, signal: i32) -> io::Result<()> {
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
pub(crate) fn generation_gone(pid: u32) -> bool {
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
pub(crate) fn process_proven_exited(pid: u32) -> bool {
    // `kill` takes a `pid_t`: convert exactly, never wrapping — a
    // negative `pid_t` would address a process GROUP. Zero addresses
    // the caller's own group, so it proves nothing either.
    let Ok(target) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if target <= 0 {
        return false;
    }
    if unsafe { libc::kill(target, 0) } == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Whether the view's whole original thread group provably exited:
/// the proof behind the zero-byte exit wording and the errno'd
/// mem-open silent path. It holds when the retained pidfd reports the
/// group gone, when the leader and every member are past user mode
/// ([`PidPin::final_exit_in_progress`]: held member task directories
/// with birth and `Tgid` re-validation, failing closed on a
/// listed-but-gone member, closed by a thread census — a zombie leader
/// whose unreleased thread count is exactly accounted for by proven
/// members, so a non-leader `exec` that hands the leader's pid and start
/// time to a live thread cannot pass), or when `kill` answers `ESRCH`
/// ([`process_proven_exited`], hidepid-proof). Pidfd authority only for
/// the pin arm: a start-time fallback pin's mismatch means the pid was
/// reused by a live process, which is NOT an exit. A fallback pin with
/// an unreadable task set, an exhausted proof budget, or a zombie
/// leader with live members is unproven, never exited.
///
/// Requires a TGID view: [`PidPin::open`] refuses non-leader TIDs, so
/// the kill arm never proves a thread gone while its group lives.
///
/// Two documented exceptions keep their own proof: the cold-churn
/// mem arm (a zombie-aware leader read, not a whole-group proof) and
/// the engine's `generation_dead` silence for unreadable members
/// (owned by MT-EXIT-SCAN; this helper governs the mid-scan exit
/// decision, that path owns its per-class accounting). Silent paths
/// must use this proof or a documented exception, never an empty maps
/// re-read alone: a zombie-leader group shows empty TGID maps while
/// alive, and a leader running `exit_mm` empties its TGID maps while
/// members keep the mm — either would drop gaps for a live group.
pub(crate) fn whole_group_proven_exited(view: &ProcessView) -> bool {
    // Pidfd authority only: without it a mismatch is pid reuse.
    if view.retained_pin().pidfd().is_ok() && view.original_exited() == Ok(true) {
        return true;
    }
    // Leader and every member past user mode. Pidfd only inside: a
    // fallback pin never qualifies, and an exhausted budget is false.
    if view.final_exit_in_progress() {
        return true;
    }
    process_proven_exited(view.pid())
}

/// Whether the view's leader is inside its own teardown: the same
/// generation (birth match), not yet a zombie or dead, but already in
/// `do_exit` (`PF_EXITING`). Such a group proves nothing yet — the census
/// needs the zombie — but it is not live either: it will prove within its
/// page-teardown window (~160 ms at 1 GiB), so the engine holds its
/// refusals and re-proves once after a bounded wait instead of filing
/// loud gaps. A live leader (no `PF_EXITING`), a zombie or dead leader, a
/// reused pid, an unreadable stat and a fallback pin without a retained
/// birth all read false and stay on the immediate loud path.
pub(crate) fn leader_exiting_not_zombie(view: &ProcessView) -> bool {
    let Some(retained) = view.start_time() else {
        return false;
    };
    let Ok(stat) = read_proc_stat(view.pid()) else {
        return false;
    };
    let Ok(birth) = start_time_from_stat(&stat) else {
        return false;
    };
    if birth != retained {
        return false;
    };
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    let mut fields = stat[end + 1..].split_whitespace();
    let state = fields.next().unwrap_or("");
    if stat_state_is_dead(state) {
        return false;
    }
    stat_flags_from_stat_text(&stat).is_some_and(|flags| flags & leader_exit::PF_EXITING != 0)
}
