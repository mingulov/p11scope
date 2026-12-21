//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_projection.rs

#[path = "tests/loss_tests.rs"]
mod loss_tests;
#[path = "tests/prearm_read.rs"]
pub(in crate::metrics) mod prearm_read;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
