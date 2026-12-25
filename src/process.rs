//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
#[allow(dead_code)]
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
#[cfg(test)]
pub(crate) use scopekit_process::leader_is_sole_task;
pub(crate) use scopekit_process::{
    ClosingProof, GenerationProof, OriginalGenerationState, ProcPin, StatRefusal, TaskStat,
    WeakProcessCustody, ended_generation_dead, generation_dead, generation_gone, leader_exit,
    leader_stat_live, metered_pid_generation, pid_generation_ended, process_is_kthread,
    process_is_zombie, process_proven_exited, process_start_time, process_stat_pair,
    read_proc_stat, relative_proc_open, scan_failure_gone,
};
pub use scopekit_process::{MissingNamedProcess, PidPin};
pub(crate) use view_filesystem::{
    MappedOpenError, ViewFilesystem, cold_filesystem_deadline, observer_mount_namespace,
    snapshot_leader_is_zombie, with_cold_snapshot_filesystem,
};
#[cfg(test)]
pub(crate) use view_filesystem::{PinnedMountinfoGuard, pin_mountinfo_for_test};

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
pub(crate) use test_views::{
    reused_process_view_for_test, start_time_pinned_process_view_for_test,
    unprovable_process_view_for_test,
};

/// Test-only observer for live generation probes
/// (`PidPin::generation_sameness`: one pidfd poll, or one
/// `/proc/<pid>/stat` read on the fallback pin), so twins can count the
/// probes a code path issues.
#[cfg(test)]
pub(crate) use scopekit_process::generation_probe_test;

#[cfg(test)]
mod tests;
