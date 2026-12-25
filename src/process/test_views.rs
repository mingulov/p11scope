//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs
//! Test-staged process views (reused, unprovable and start-time-only
//! pins), split from `src/process.rs`.
use super::*;

pub(crate) fn reused_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    let retained = process_start_time(pid)
        .map_err(|error| format!("cannot build reused-pid test view: {error}"))?
        .wrapping_add(1);
    view.pin = Arc::new(PidPin::test_pidfd_fallback(pid, Some(retained)));
    Ok(view)
}

pub(crate) fn unprovable_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    view.pin = Arc::new(PidPin::test_pidfd_fallback(pid, None));
    Ok(view)
}

/// A view pinned by `/proc` start time only. An unreaped zombie still
/// matches this weak generation check; it has no original pidfd authority
/// for full-image custody or cold filesystem proof.
pub(crate) fn start_time_pinned_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    let retained = process_start_time(pid)
        .map_err(|error| format!("cannot build start-time-pinned test view: {error}"))?;
    view.pin = Arc::new(PidPin::test_pidfd_fallback(pid, Some(retained)));
    Ok(view)
}

/// Whether the main thread under this number has finished and still waits to
/// be collected, or for its other threads.
pub(crate) fn main_thread_finished(pid: u32) -> bool {
    matches!(look(pid), Look::Held(stat) if stat.dead())
}
