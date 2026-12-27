//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use scopekit_procfs::stat::{
    PF_KTHREAD, read_stat_path, start_time_from_stat, stat_flags_from_stat_text,
    stat_pair_from_stat,
};
use std::path::Path;

/// The whole `/proc/<pid>/stat`.
pub fn read_proc_stat(pid: u32) -> io::Result<String> {
    #[cfg(any(test, feature = "test-hook"))]
    generation_probe_test::note_stat_read();
    read_stat_path(format!("/proc/{pid}/stat"))
}

/// Whether a stat line says that the task is a kernel thread (`PF_KTHREAD`
/// in its flags); `None` when the line has no readable flags.
pub fn stat_is_kthread(stat: &str) -> Option<bool> {
    stat_flags_from_stat_text(stat).map(|flags| flags & PF_KTHREAD != 0)
}

/// Whether a stat read shows a kernel thread. A failed read and a line without
/// readable flags answer false: such a process counts as a user process.
pub fn read_shows_kthread(stat: io::Result<String>) -> bool {
    stat.is_ok_and(|stat| stat_is_kthread(&stat) == Some(true))
}

/// True when `pid` is a kernel thread: no user address space, hence no exe
/// link. An unreadable pid is merely unknown here and answers false.
pub fn process_is_kthread(pid: u32) -> bool {
    read_shows_kthread(read_proc_stat(pid))
}

/// [`process_is_kthread`] for the stat file below `proc_root`.
pub fn process_is_kthread_under(proc_root: &Path, pid: u32) -> bool {
    read_shows_kthread(read_stat_path(proc_root.join(pid.to_string()).join("stat")))
}

/// Whether a failed read says that no process has the number: there is no
/// such file, or it was opened just before the process was collected.
pub(crate) fn stat_error_means_reaped(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

pub fn process_start_time(pid: u32) -> io::Result<u64> {
    let stat = read_proc_stat(pid)?;
    start_time_from_stat(&stat)
}

/// `(start_time, ppid)` from ONE `/proc/<pid>/stat` read: the generation
/// and its parent share the line, so pid reuse between two reads cannot
/// mix them. Each field is `None` independently when the line is
/// unreadable or that field is malformed, so a good start_time survives
/// a malformed ppid.
pub fn process_stat_pair(pid: u32) -> (Option<u64>, Option<u32>) {
    let Ok(stat) = read_proc_stat(pid) else {
        return (None, None);
    };
    stat_pair_from_stat(&stat)
}
