//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Task 3 Stage A privileged gates: real fentry hooks, calibration, stamps
//! and routing against owned workloads with independent ledgers. Explicitly
//! selected ignored tests; they fail (never skip) on unavailable support.

use super::*;
use crate::discovery::identity::pin_scanned_view_objects;
include!("instance_tests/part_001.rs");
include!("instance_tests/part_002.rs");
include!("instance_tests/part_003.rs");
include!("instance_tests/part_004.rs");
include!("instance_tests/part_005.rs");
include!("instance_tests/part_006.rs");
include!("instance_tests/part_007.rs");
include!("instance_tests/part_008.rs");
