//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture_tests/publication_progress_tests.rs

use super::*;

impl Driver {
    /// A stop finds the second collection behind a publication that waits.
    fn stopped_before_second_apply(log: &Log) -> Self {
        let mut driver = Self::new(
            log,
            false,
            &[Poll::Published, Poll::Published, Poll::Pending],
        );
        driver.pending_on_collect = true;
        driver.stop_on_emission = false;
        driver.stop_after_poll = Some(3);
        driver
    }
}

/// A finished first pass still goes in, which a stopped host refuses.
pub(super) fn first_pass_waits(outcome: &ClassicOutcome<ScriptedLane>) -> bool {
    let run = outcome.retained.as_ref().unwrap();
    outcome.error.is_none()
        && run.completed_passes == 0
        && matches!(run.pass, RetainedPass::Collected { .. })
}

include!("retained_completion_tests/part_001.rs");
include!("retained_completion_tests/part_002.rs");
include!("retained_completion_tests/part_003.rs");
include!("retained_completion_tests/part_004.rs");
