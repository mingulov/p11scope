//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Bounded Linux process identity tracking for node-wide captures.

use crate::discovery::scan::CaptureWorkBudget;
use crate::semantics::ProcessKey;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal, SemanticResourceReserver,
};
use scopekit_procfs::mountinfo::{
    MountinfoProgress, MountinfoStep, read_mountinfo, read_mountinfo_resumable,
};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

// Staged DR04 backend; no live caller metadata publication is wired yet.
pub(crate) mod cgroup_context;
pub(crate) mod child;
mod view_filesystem;

mod custody;
mod loader_pid;
mod mount_table;
mod process_view;
mod tracker;
use std::sync::Arc;

pub(crate) use self::custody::*;
pub(crate) use self::loader_pid::*;
pub(crate) use self::mount_table::*;
pub use self::process_view::*;
pub use self::tracker::*;
pub(crate) use scopekit_process::{
    At, ClosingProof, Life, Look, ProcPin, StatRefusal, TaskStat, WeakProcessCustody, leader_exit,
    life_by_start, life_by_start_metered, look, number_has_ended, number_is_free,
    process_is_kthread, process_is_kthread_under, process_start_time, process_stat_pair,
    read_shows_kthread, relative_proc_open, runs_no_more, stat_is_kthread,
};
pub use scopekit_process::{MissingNamedProcess, PidPin};
pub(crate) use scopekit_process::{
    RecordClocks, There, Unsure, clock_tick_ns, not_started_before, record_there_at, there_at,
};
pub(crate) use view_filesystem::{
    MappedOpenError, ViewFilesystem, cold_filesystem_deadline, observer_mount_namespace,
    snapshot_leader_is_zombie, with_cold_snapshot_filesystem,
};
#[cfg(test)]
pub(crate) use view_filesystem::{PinnedMountinfoGuard, pin_mountinfo_for_test};

/// A `/proc` start time for the book of the programs that nobody read.
pub(crate) fn born(start_tick: Option<u64>) -> Option<p11scope_unseen::Born> {
    start_tick.map(|ticks| p11scope_unseen::Born {
        ticks,
        not_before: RecordClocks::read().map(|clocks| not_started_before(ticks, clocks)),
    })
}

#[cfg(test)]
thread_local! {
    static MOUNTINFO_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static MOUNTINFO_DISCARDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many parked mount-table reads this thread discarded because the
/// mount namespace changed before they completed (resume seam).
#[cfg(test)]
pub(crate) fn mountinfo_discards_for_test() -> u64 {
    MOUNTINFO_DISCARDS.with(std::cell::Cell::get)
}

/// How many `/proc/<pid>/mountinfo` tables this thread has read through a
/// retained process view (H-3 seam).
#[cfg(test)]
pub(crate) fn mountinfo_reads_for_test() -> u64 {
    MOUNTINFO_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[path = "process/cold_view_tests.rs"]
pub(crate) mod cold_view_tests;

#[cfg(test)]
#[path = "process/test_views.rs"]
mod test_views;
#[cfg(test)]
pub(crate) use scopekit_process::EndProof;
#[cfg(test)]
pub(crate) use test_views::{
    main_thread_finished, reused_process_view_for_test, start_time_pinned_process_view_for_test,
    unprovable_process_view_for_test,
};

/// Test-only observer for live generation probes
/// (`PidPin::life`: one pidfd poll, or one
/// `/proc/<pid>/stat` read on the fallback pin), so twins can count the
/// probes a code path issues.
#[cfg(test)]
pub(crate) use scopekit_process::generation_probe_test;

#[cfg(test)]
mod tests;
