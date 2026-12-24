//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! WP-7 linked-stop cell (12-case prep/offset matrix): request the Joint
//! finish 0, 1, 5 and 20 ms after the post-release prep flow, and pin
//! Published-then-WoundDown, the at-Q stash publication, and the abandon
//! naming lines. Root BPF lane, run serially. A live last waiter before
//! stop is unreachable (collected ticks resolve waiters same tick), so
//! the matrix stands as linked stop coverage; the last-waiter invariant
//! is carried by the machine twins named on the test cell.
//! The held-call fixture below
//! is duplicated from `privileged_tests.rs` (same revision): that file is
//! owned by another lane and its helpers are private, so this cell carries
//! its own copies (each provenance-noted); crate-visible production APIs
//! are shared, never copied.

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
