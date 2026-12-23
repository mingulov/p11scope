//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The native lane over a scripted facade and a real coordinator (scripted
//! process source, scripted catalogs): the exact call order of startup,
//! passes and stop, and what each ordering rule buys end to end.

use super::*;
include!("capture_tests/part_001.rs");
include!("capture_tests/part_002.rs");
include!("capture_tests/part_003.rs");
include!("capture_tests/part_004.rs");
include!("capture_tests/part_005.rs");
include!("capture_tests/part_006.rs");
include!("capture_tests/part_007.rs");

#[path = "capture_sweep_tests.rs"]
mod sweep_tests;
include!("capture_tests/part_008.rs");
include!("capture_tests/part_009.rs");
include!("capture_tests/part_010.rs");
include!("capture_tests/part_011.rs");

/// Exercise the production loop, real native-lane staging and coordinator;
/// only publication readiness and the scoped completion callback are scripted.
/// These controls supply no actual Joint or installed cgroup qualification.
#[path = "capture_tests/publication_progress_tests.rs"]
mod publication_progress_tests;
include!("capture_tests/part_012.rs");
include!("capture_tests/part_013.rs");
