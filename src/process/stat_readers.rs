//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;
use scopekit_procfs::stat::{
    PF_KTHREAD, read_stat_bytes, start_time_from_stat, stat_flags_from_stat_text,
    stat_pair_from_stat, stat_state_is_dead, stat_state_live_word,
};

/// The whole `/proc/<pid>/stat` in (almost always) one `read`:
/// `read_to_string` grows from 32 bytes, so it issues ~5 tiny reads per
/// stat (~13 us vs ~10 us measured, exp-pass-profile). Same bytes on
/// success — a stat bigger than the buffer falls back to `read_to_end` —
/// and the same `InvalidData` on non-UTF-8 and `NotFound` for a reaped
/// pid (exit detection in `gone_from`).
pub(super) fn read_proc_stat(pid: u32) -> io::Result<String> {
    let file = std::fs::File::open(format!("/proc/{pid}/stat"))?;
    read_stat_bytes(file)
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
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    stat[end + 1..]
        .split_whitespace()
        .next()
        .is_some_and(|state| state == "Z")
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
    match start_time_from_stat(&stat) {
        Ok(birth) if birth != start_time => true,
        Ok(_) => {
            let zombie = stat
                .rfind(')')
                .is_some_and(|end| stat[end + 1..].split_whitespace().next() == Some("Z"));
            zombie && leader_is_sole_task(pid)
        }
        Err(_) => false,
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
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    stat[end + 1..]
        .split_whitespace()
        .next()
        .is_some_and(stat_state_is_dead)
}

/// Whether a member whose scan failed is gone for skip purposes. The pin's
/// `original_exited` verdict stands, but a fallback pin (pidfd refused:
/// FD pressure, seccomp) still matches an unreaped zombie's start time,
/// so a fresh `generation_dead` read covers the zombie the pin cannot see.
/// Reuse-safe like `generation_dead`: either verdict only fires when the
/// original generation is provably dead.
pub(crate) fn scan_failure_gone(original_exited: bool, pid: u32) -> bool {
    original_exited || generation_dead(pid)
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
