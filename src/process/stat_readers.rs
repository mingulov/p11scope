//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;
use scopekit_procfs::stat::{
    PF_KTHREAD, parse_stat, read_stat_path, start_time_from_stat, stat_flags_from_stat_text,
    stat_pair_from_stat, stat_state_live_word,
};

/// The whole `/proc/<pid>/stat`: `NotFound` for a reaped pid (exit
/// detection in `gone_from`).
pub(super) fn read_proc_stat(pid: u32) -> io::Result<String> {
    read_stat_path(format!("/proc/{pid}/stat"))
}

/// True when `pid` names a zombie: the generation exited but its parent
/// has not reaped it, so `/proc/<pid>/stat` still parses while the
/// process is dead. Any read or parse failure answers false — an
/// unreadable pid is merely unknown here, and `generation_gone` covers
/// the reaped case. The inventory adapter treats zombies as exited:
/// without this, an unreaped target (the observer is often its parent)
/// re-admits every pass under a fresh caller ID.
pub(crate) fn process_is_zombie(pid: u32) -> bool {
    let Ok(stat) = read_proc_stat(pid) else {
        return false;
    };
    parse_stat(stat.as_bytes()).is_ok_and(|fields| fields.state == b"Z")
}

/// True when `pid` is a kernel thread (`PF_KTHREAD` in its stat
/// flags): no user address space, hence no exe link. Any read or parse
/// failure answers false — an unreadable pid is merely unknown here.
pub(crate) fn process_is_kthread(pid: u32) -> bool {
    read_proc_stat(pid)
        .ok()
        .and_then(|stat| stat_flags_from_stat_text(&stat))
        .is_some_and(|flags| flags & PF_KTHREAD != 0)
}

/// True when a `/proc/<pid>/stat` read affirmatively shows a live
/// leader: the read succeeds, the line frames past `comm`, and the
/// state word is a single letter that is not a dead word. A denied or
/// malformed read answers false: an inconclusive read proves nothing,
/// so the leader-alive proof withholds it while ordinary observation
/// continues. This is the affirmative dual of [`generation_dead`]:
/// unknown is neither dead nor live.
pub(crate) fn leader_stat_live(pid: u32) -> bool {
    let Ok(stat) = read_proc_stat(pid) else {
        return false;
    };
    stat_state_live_word(&stat)
}

/// Whether the generation `(pid, start_time)` has ended for good: no
/// process holds the pid, another generation (a different start time)
/// holds it, or it is an unreaped zombie leader whose task directory
/// lists no thread but itself (every member exited). A zombie leader
/// with a listed member, a live state and an unreadable stat line or
/// task directory prove nothing.
pub(crate) fn pid_generation_ended(pid: u32, start_time: u64) -> bool {
    let stat = match read_proc_stat(pid) {
        Ok(stat) => stat,
        Err(error) => return error.kind() == io::ErrorKind::NotFound,
    };
    let Ok(fields) = parse_stat(stat.as_bytes()) else {
        return false;
    };
    match fields.start_time {
        Some(birth) if birth != start_time => true,
        Some(_) => fields.state == b"Z" && leader_is_sole_task(pid),
        None => false,
    }
}

/// Whether `/proc/<pid>/task` lists exactly the leader's own tid (one
/// bounded directory read; any read failure answers false).
pub(crate) fn leader_is_sole_task(pid: u32) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    let leader = pid.to_string();
    let mut seen_leader = false;
    for entry in entries.take(2) {
        let Ok(entry) = entry else {
            return false;
        };
        if entry.file_name().to_str() != Some(leader.as_str()) {
            return false;
        }
        seen_leader = true;
    }
    seen_leader
}

/// True when `pid` is provably dead: reaped (`/proc/<pid>/stat` is gone),
/// zombie (state `Z`), or dead (state `X`). A single stat read classifies
/// all three, so a reap or exit between two reads cannot strand a dead
/// generation as unknown; any other read or parse failure answers false
/// (fail-closed: the caller keeps its unknown). Discovery skip sites use
/// this so an unreaped exit stays silent like a reaped one.
pub(crate) fn generation_dead(pid: u32) -> bool {
    let stat = match read_proc_stat(pid) {
        Ok(stat) => stat,
        Err(error) => return error.kind() == io::ErrorKind::NotFound,
    };
    parse_stat(stat.as_bytes()).is_ok_and(|fields| fields.state_is_dead())
}

/// [`generation_dead`] for a process whose pidfd already says that it ended.
/// Beside that proof, a stat file that was opened just before the reap counts
/// too: its read finds no process (`ESRCH`).
pub(crate) fn ended_generation_dead(pid: u32) -> bool {
    generation_dead(pid) || read_proc_stat(pid).is_err_and(|error| stat_error_means_reaped(&error))
}

pub(super) fn stat_error_means_reaped(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// Whether a member whose scan failed is gone for skip purposes. The pin's
/// `original_exited` verdict stands, but a fallback pin (pidfd refused:
/// FD pressure, seccomp) still matches an unreaped zombie's start time,
/// so a fresh `generation_dead` read covers the zombie the pin cannot see.
/// Reuse-safe like `generation_dead`: either verdict only fires when the
/// original generation is provably dead.
///
/// A process in the middle of `do_exit` counts too: it has already dropped
/// its memory map, so its scan fails, but it is no zombie yet and its pidfd
/// is not ready.
pub(crate) fn scan_failure_gone(original_exited: bool, pid: u32) -> bool {
    original_exited || generation_dead(pid) || generation_exiting(pid)
}

/// Whether `pid` can never run user code again although it is no zombie yet.
fn generation_exiting(pid: u32) -> bool {
    let (Ok(first), Ok(second)) = (read_proc_stat(pid), read_proc_stat(pid)) else {
        return false;
    };
    sole_task_exiting(&first, &second)
}

/// Two reads of one process, both showing its only thread past the start of
/// `do_exit` (`PF_EXITING` is never cleared). One read is not enough: the
/// kernel prints the flags after the thread count, so the thread could have
/// started another one in between. The second count was taken when the thread
/// was already exiting and could start none.
pub(super) fn sole_task_exiting(first: &str, second: &str) -> bool {
    let exiting = |stat: &str| {
        let fields = parse_stat(stat.as_bytes()).ok()?;
        let exiting = fields.flags_u32()? & scopekit_procfs::stat::PF_EXITING != 0;
        (exiting && fields.num_threads? <= 1)
            .then_some(fields.start_time)
            .flatten()
    };
    matches!((exiting(first), exiting(second)), (Some(one), Some(two)) if one == two)
}

pub(super) fn gone_from(start_time: io::Result<u64>) -> bool {
    start_time.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn process_start_time(pid: u32) -> io::Result<u64> {
    let stat = read_proc_stat(pid)?;
    start_time_from_stat(&stat)
}

/// `(start_time, ppid)` from ONE `/proc/<pid>/stat` read: the generation
/// and its parent share the line, so pid reuse between two reads cannot
/// mix them. Each field is `None` independently when the line is
/// unreadable or that field is malformed, so a good start_time survives
/// a malformed ppid.
pub(crate) fn process_stat_pair(pid: u32) -> (Option<u64>, Option<u32>) {
    let Ok(stat) = read_proc_stat(pid) else {
        return (None, None);
    };
    stat_pair_from_stat(&stat)
}
