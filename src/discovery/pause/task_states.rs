//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Reading task states, births and the clock tick.

use super::*;
use scopekit_procfs::stat::{parse_task_start, parse_task_state};
use scopekit_procfs::status::{status_stop_pending, status_untraced};
use std::path::{Path, PathBuf};

/// Whether a `/proc` read failed because the thread or the program is gone:
/// the entry was removed, or it was opened and the read found no task.
fn is_gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// The `stat` file of every thread listed in `task_dir`. A thread that ended
/// since the list was made is left out, and so is every thread of a program
/// that is gone. A program that exits threads all the time is an ordinary one.
fn thread_stats(task_dir: &Path) -> Result<Vec<(u32, Vec<u8>)>, String> {
    let failed = |error| format!("cannot enumerate {}: {error}", task_dir.display());
    let directory = match std::fs::read_dir(task_dir) {
        Ok(directory) => directory,
        Err(error) if is_gone(&error) => return Ok(Vec::new()),
        Err(error) => return Err(failed(error)),
    };
    let mut threads = Vec::new();
    for entry in directory {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if is_gone(&error) => break,
            Err(error) => return Err(failed(error)),
        };
        let tid: u32 = entry
            .file_name()
            .to_string_lossy()
            .parse()
            .map_err(|_| format!("invalid task directory in {}", task_dir.display()))?;
        match std::fs::read(entry.path().join("stat")) {
            Ok(stat) => threads.push((tid, stat)),
            Err(error) if is_gone(&error) => {}
            Err(error) => return Err(format!("cannot read task {tid} state: {error}")),
        }
    }
    Ok(threads)
}

fn task_dir(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/task"))
}

/// One value from each task's `/proc/<pid>/task/<tid>/stat`, by thread id
/// (see [`thread_stats`]). Empty when the program is gone.
fn read_each_task<T>(
    pid: u32,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> Result<BTreeMap<u32, T>, String> {
    thread_stats(&task_dir(pid))?
        .into_iter()
        .map(|(tid, stat)| {
            let value = parse(&stat).ok_or_else(|| format!("cannot parse task {tid} state"))?;
            Ok((tid, value))
        })
        .collect()
}

/// Every task of `pid` and its `/proc` state letter. Crate-visible so the
/// owned-run shutdown tests read tasks exactly as the coordinator does.
pub(crate) fn read_task_states(pid: u32) -> Result<BTreeMap<u32, u8>, String> {
    read_each_task(pid, parse_task_state)
}

/// Whether a SIGSTOP sent to the whole process `pid`, as the hook sends it,
/// waits to be delivered or has stopped a task. The task that takes the signal
/// becomes stopped in the same locked step, so the pending set is read first
/// and a stop cannot slip between the two reads. A tracer splits that step: it
/// may hold the task between the two, so nothing is known about a traced
/// child. A task that exits meanwhile is not a stopped one.
pub(super) fn read_stop_landed(pid: u32) -> Result<bool, String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| format!("cannot read the signals of pid {pid}: {error}"))?;
    if status_stop_pending(&status).ok_or_else(|| format!("cannot parse signals of pid {pid}"))? {
        return Ok(true);
    }
    if !status_untraced(&status) {
        return Err(format!("pid {pid} may be traced"));
    }
    for (_, stat) in thread_stats(&task_dir(pid))? {
        match parse_task_state(&stat) {
            Some(b'T' | b't') => return Ok(true),
            Some(_) => {}
            None => return Err(format!("cannot parse a task state of pid {pid}")),
        }
    }
    Ok(false)
}

/// Every task of `pid` with its state letter and kernel start time, from one
/// read of each `/proc/<pid>/task/<tid>/stat` (fields 3 and 22), so a
/// thread's state and identity come from the same read. As in
/// [`read_task_states`], an unreadable `stat` file or state is an error (the
/// sample then refuses); a start time that cannot be parsed is undated
/// (`None`), which the coordinator treats as a changed set, never as covered.
pub(crate) fn read_task_samples(pid: u32) -> Result<BTreeMap<u32, TaskSample>, String> {
    read_each_task(pid, |stat| {
        Some(TaskSample {
            state: parse_task_state(stat)?,
            start: parse_task_start(stat),
        })
    })
}

/// Whether a thread's birth provably follows the last completed provider hook
/// attach: `start_ticks * tick_ns > attach_ns` (ruling PT-3).
///
/// Why the floor alone is sound: `fs/proc/array.c` `do_task_stat` reports
/// `nsec_to_clock_t(timens_add_boottime_ns(task->start_boottime))`.
/// `copy_process` (`kernel/fork.c`) sets `start_boottime =
/// ktime_get_boottime_ns()` before the task is made visible or woken, so it
/// precedes anything the thread runs. `timens_add_boottime_ns` adds the
/// *reader's* time-namespace boottime offset, the same offset
/// `posix_get_boottime_timespec` (`kernel/time/posix-timers.c`) adds to this
/// observer's own `CLOCK_BOOTTIME`, so both values share one domain. With
/// `NSEC_PER_SEC % USER_HZ == 0` (USER_HZ 100 on x86-64), `nsec_to_clock_t`
/// is an exact floor division, so `start_ticks * tick_ns <= birth_ns`; a
/// truncated `tick_ns` only lowers the bound. Hence a floor strictly after
/// the attach proves the birth is after it. Checked against the 6.6.157,
/// 6.12.111 and 7.0.14 sources. Without a margin, this also relies on the
/// kernel's boot clock being ordered across CPUs: an attach completion read on
/// one CPU before a `clone` on another never reads later than that child's
/// `start_boottime` (both come from the one system-wide timekeeper). Equality
/// is not covered, and neither is a missing instant (none recorded or one in
/// flight) or a saturated one.
pub(super) fn birth_covered(start_ticks: u64, last_attach_boot_ns: Option<u64>) -> bool {
    last_attach_boot_ns.is_some_and(|attach| {
        crate::process::there_at(start_ticks, crate::process::At::Own(attach))
            == crate::process::There::BornLater
    })
}

/// Holds a confirmed stop's resume until the boot clock has crossed into the
/// clock tick after the last completed provider hook attach. A thread the
/// child starts once resumed is dated by its floored tick ([`birth_covered`]),
/// and a birth inside the attach's own tick floors at or before the attach, so
/// it would keep the stop partial although it came after the hooks. Every
/// such thread is born after the resume, so once the resume is past the next
/// tick boundary its floor is at or past that boundary, strictly after the
/// attach. This changes only when the child resumes, never which births are
/// covered. The hold makes at most one tick's worth of the existing 1 ms
/// waits (each may oversleep). A resume observed after the stop `deadline`
/// fails the run, so the hold only starts a wait while the wait, plus one
/// clock tick of headroom for oversleep, the resume and the observer's first
/// read, still fits before the deadline; otherwise, or when the stop clock
/// cannot be read or the margin overflows, it resumes at once. This makes a
/// late observation unlikely, not impossible: a wait that oversleeps by more
/// than the headroom can still end past the deadline. A birth inside the
/// attach's tick then stays partial at the next stop, the safe direction. With no recorded attach, an unreadable boot
/// clock, a saturated instant or a zero tick there is nothing to wait for.
/// Only a failed wait is an error.
pub(super) fn hold_until_the_attach_tick_passes(
    io: &mut impl PauseIo,
    deadline: u64,
) -> Result<(), String> {
    let Some(mut boot) = io.boot_now_ns() else {
        return Ok(());
    };
    let Some(attach) = io.last_hook_attach_boot_ns() else {
        return Ok(());
    };
    let tick = clock_tick_ns();
    let Some(boundary) = attach
        .checked_div(tick)
        .and_then(|ticks| ticks.checked_add(1))
        .and_then(|ticks| ticks.checked_mul(tick))
    else {
        return Ok(());
    };
    for _ in 0..=tick / SAMPLE_NS {
        if boot >= boundary {
            return Ok(());
        }
        let wait_end = io.now_ns().ok().and_then(|now| {
            now.checked_add(SAMPLE_NS)
                .and_then(|end| end.checked_add(tick))
        });
        match wait_end {
            Some(end) if end <= deadline => {}
            _ => return Ok(()),
        }
        io.wait_one_ms()?;
        let Some(read) = io.boot_now_ns() else {
            return Ok(());
        };
        boot = read;
    }
    Ok(())
}

pub(crate) use crate::process::clock_tick_ns;

#[cfg(test)]
mod tests {
    use super::*;

    /// A thread that ends between the list and the read is left out, and a
    /// program that is gone has no threads; neither is an error.
    #[test]
    fn a_thread_that_is_gone_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        for tid in ["7", "8"] {
            std::fs::create_dir(dir.path().join(tid)).unwrap();
        }
        std::fs::write(dir.path().join("7/stat"), b"7 (a) T 1").unwrap();
        // 8 is listed and has no stat any more.
        assert_eq!(
            thread_stats(dir.path()),
            Ok(vec![(7, b"7 (a) T 1".to_vec())])
        );
        assert_eq!(thread_stats(&dir.path().join("gone")), Ok(Vec::new()));
        // What the read of an opened `stat` says for a thread that ended.
        assert!(is_gone(&std::io::Error::from_raw_os_error(libc::ESRCH)));
        assert!(!is_gone(&std::io::Error::from_raw_os_error(libc::EACCES)));
    }
}
