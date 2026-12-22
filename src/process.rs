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
#[cfg(test)]
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

// Staged DR04 backend; no live caller metadata publication is wired yet.
#[allow(dead_code)]
pub(crate) mod cgroup_context;
pub(crate) mod child;
pub(crate) mod leader_exit;
mod view_filesystem;

mod exit_probe;
mod loader_pid;
mod mount_table;
mod pid_pin;
mod process_view;
mod stat_readers;
mod tracker;
use std::sync::{Arc, Weak};

pub(crate) use self::exit_probe::*;
pub(crate) use self::loader_pid::*;
pub(crate) use self::mount_table::*;
pub use self::pid_pin::*;
pub use self::process_view::*;
pub(crate) use self::stat_readers::*;
pub use self::tracker::*;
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
pub(crate) mod generation_probe_test;

#[cfg(test)]
mod proc_custody_tests;

#[cfg(test)]
mod tests;
