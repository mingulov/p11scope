//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! WP-7 linked-stop cell (12-case prep/offset matrix): request the Joint
//! finish 0, 1, 5 and 20 ms after the post-release prep flow, and pin
//! Published-then-WoundDown, the at-Q stash publication, and the abandon
//! naming lines. Root BPF lane, run serially. A live last waiter before
//! stop is unreachable (collected ticks resolve waiters same tick), so
//! the matrix stands as linked stop coverage; the last-waiter invariant
//! is carried by the machine twins named on the test cell.
//! The held-call fixture below is a copy of the one in `privileged_tests.rs`;
//! the lane and coordinator helpers are shared (`joint_live_fixture.rs`).

use super::joint_live_fixture::*;
use super::*;
include!("joint_stop_races_privileged_tests/part_001.rs");
include!("joint_stop_races_privileged_tests/part_002.rs");
include!("joint_stop_races_privileged_tests/part_003.rs");
include!("joint_stop_races_privileged_tests/part_004.rs");
include!("joint_stop_races_privileged_tests/part_005.rs");
include!("joint_stop_races_privileged_tests/part_006.rs");
include!("joint_stop_races_privileged_tests/part_007.rs");
#[path = "joint_stop_races_privileged_tests/seal_shed_verdict.rs"]
mod seal_shed_verdict;
use seal_shed_verdict::seal_cell_shed_verdict;
