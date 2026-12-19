//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Progress-sink publication of the capture budget.

use super::*;
use crate::discovery::scan::ScanLimits;
use crate::scope::inventory_cgroup::CollectionProgress;

fn fresh_budget() -> CaptureWorkBudget {
    CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 1 << 20,
        total_bytes: 1 << 20,
    })
}

#[test]
fn recorded_io_advances_progress_sink() {
    let progress = CollectionProgress::new();
    let before = progress.get();
    let mut budget = fresh_budget();
    budget.set_progress(CollectionProgress::new());
    // A budget with a detached sink must not move the observed counter.
    budget.record_io(7);
    assert_eq!(progress.get(), before);
    budget.set_progress(progress.clone());
    budget.record_io(7);
    budget.record_window_io(9);
    assert_eq!(
        progress.get(),
        before + 2,
        "each completed read publishes progress"
    );
    budget.set_progress(CollectionProgress::new());
    budget.record_io(7);
    assert_eq!(
        progress.get(),
        before + 2,
        "detaching the sink stops publication"
    );
}

#[test]
fn child_budgets_publish_to_parent_sink() {
    let progress = CollectionProgress::new();
    let before = progress.get();
    let mut budget = fresh_budget();
    budget.set_progress(progress.clone());
    let mut child = budget.shard_shadow();
    child.record_io(3);
    assert_eq!(
        progress.get(),
        before + 1,
        "shard shadows publish through the parent sink"
    );
}
