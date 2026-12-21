//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Reading task states, births and the clock tick.

use super::*;

/// Every task of `pid` and its `/proc` state letter. Crate-visible so the
/// owned-run shutdown tests read tasks exactly as the coordinator does.
pub(crate) fn read_task_states(pid: u32) -> Result<BTreeMap<u32, u8>, String> {
    let directory = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|error| format!("cannot enumerate task set for pid {pid}: {error}"))?;
    let mut states = BTreeMap::new();
    for entry in directory {
        let entry =
            entry.map_err(|error| format!("cannot enumerate task for pid {pid}: {error}"))?;
        let name = entry.file_name();
        let tid: u32 = name
            .to_string_lossy()
            .parse()
            .map_err(|_| format!("invalid task directory for pid {pid}"))?;
        let stat = std::fs::read(entry.path().join("stat"))
            .map_err(|error| format!("cannot read task {tid} state: {error}"))?;
        let state =
            parse_task_state(&stat).ok_or_else(|| format!("cannot parse task {tid} state"))?;
        states.insert(tid, state);
    }
    if states.is_empty() {
        Err(format!("pid {pid} has an empty task set"))
    } else {
        Ok(states)
    }
}

pub(super) fn parse_task_state(stat: &[u8]) -> Option<u8> {
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    (stat.get(close + 1) == Some(&b' '))
        .then(|| stat.get(close + 2).copied())
        .flatten()
}

/// Every task of `pid` with its state letter and kernel start time, from one
/// read of each `/proc/<pid>/task/<tid>/stat` (fields 3 and 22), so a
/// thread's state and identity come from the same read. As in
/// [`read_task_states`], an unreadable `stat` file or state is an error (the
/// sample then refuses); a start time that cannot be parsed is undated
/// (`None`), which the coordinator treats as a changed set, never as covered.
pub(crate) fn read_task_samples(pid: u32) -> Result<BTreeMap<u32, TaskSample>, String> {
    let directory = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|error| format!("cannot enumerate task set for pid {pid}: {error}"))?;
    let mut samples = BTreeMap::new();
    for entry in directory {
        let entry =
            entry.map_err(|error| format!("cannot enumerate task for pid {pid}: {error}"))?;
        let name = entry.file_name();
        let tid: u32 = name
            .to_string_lossy()
            .parse()
            .map_err(|_| format!("invalid task directory for pid {pid}"))?;
        let stat = std::fs::read(entry.path().join("stat"))
            .map_err(|error| format!("cannot read task {tid} state: {error}"))?;
        let state =
            parse_task_state(&stat).ok_or_else(|| format!("cannot parse task {tid} state"))?;
        let start = parse_task_start(&stat);
        samples.insert(tid, TaskSample { state, start });
    }
    if samples.is_empty() {
        Err(format!("pid {pid} has an empty task set"))
    } else {
        Ok(samples)
    }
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
    let Some(attach) = last_attach_boot_ns else {
        return false;
    };
    start_ticks.saturating_mul(clock_tick_ns()) > attach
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

pub(super) fn parse_task_start(stat: &[u8]) -> Option<u64> {
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    let tail = stat.get(close + 1..)?;
    let field = tail
        .split(|byte| *byte == b' ')
        .filter(|token| !token.is_empty())
        .nth(19)?;
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// The kernel clock tick in nanoseconds (`sysconf(_SC_CLK_TCK)`, USER_HZ),
/// cached: start-time ticks floor births to this granularity. Falls back to
/// USER_HZ 100 when the sysconf read fails.
pub(crate) fn clock_tick_ns() -> u64 {
    static TICK_NS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *TICK_NS.get_or_init(|| {
        // SAFETY: `sysconf` takes only the name constant and returns the
        // configured value or -1; it writes through no pointer.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let hz = if hz > 0 { hz as u64 } else { 100 };
        1_000_000_000 / hz
    })
}
