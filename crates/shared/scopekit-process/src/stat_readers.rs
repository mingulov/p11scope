//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use scopekit_procfs::stat::{
    PF_KTHREAD, read_stat_path, start_time_from_stat, stat_flags_from_stat_text,
    stat_pair_from_stat,
};

/// The whole `/proc/<pid>/stat`.
pub fn read_proc_stat(pid: u32) -> io::Result<String> {
    #[cfg(any(test, feature = "test-hook"))]
    generation_probe_test::note_stat_read();
    read_stat_path(format!("/proc/{pid}/stat"))
}

/// True when `pid` is a kernel thread (`PF_KTHREAD` in its stat
/// flags): no user address space, hence no exe link. Any read or parse
/// failure answers false — an unreadable pid is merely unknown here.
pub fn process_is_kthread(pid: u32) -> bool {
    read_proc_stat(pid)
        .ok()
        .and_then(|stat| stat_flags_from_stat_text(&stat))
        .is_some_and(|flags| flags & PF_KTHREAD != 0)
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
