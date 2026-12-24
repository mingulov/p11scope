//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Uses the retained-source planner and the Session's attachment/readback seam.

use super::*;
include!("semantics_tests/part_001.rs");

#[path = "semantics_tests/initial_coverage.rs"]
mod initial_coverage;
include!("semantics_tests/part_002.rs");
include!("semantics_tests/part_003.rs");
include!("semantics_tests/part_004.rs");
include!("semantics_tests/part_005.rs");
include!("semantics_tests/part_006.rs");
include!("semantics_tests/part_007.rs");
include!("semantics_tests/part_008.rs");
include!("semantics_tests/part_009.rs");
include!("semantics_tests/part_010.rs");
include!("semantics_tests/part_011.rs");
include!("semantics_tests/part_012.rs");
include!("semantics_tests/part_013.rs");
include!("semantics_tests/part_014.rs");
#[path = "semantics_tests/stop_and_backlog_legs.rs"]
mod stop_and_backlog_legs;
use stop_and_backlog_legs::{
    held_handoffs_release_once_at_stop, recovery_progresses_under_backlog,
    requested_stop_runs_no_pass,
};
include!("semantics_tests/part_015.rs");
include!("semantics_tests/part_016.rs");
