//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
use crate::attach::BackendSelection;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::fixture_guard::DieWithParent as _;
use crate::test_support::item_pins::absent_elsewhere;
use std::ffi::OsString;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};
mod stderr_gating;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/part_009.rs");
include!("tests/part_010.rs");
include!("tests/part_011.rs");
include!("tests/part_012.rs");
include!("tests/part_013.rs");
include!("tests/part_014.rs");
include!("tests/part_015.rs");
include!("tests/part_016.rs");
include!("tests/part_017.rs");
include!("tests/part_018.rs");
include!("tests/part_019.rs");
include!("tests/part_020.rs");
include!("tests/part_021.rs");
include!("tests/part_022.rs");
include!("tests/part_023.rs");
include!("tests/part_024.rs");
include!("tests/part_025.rs");
include!("tests/part_026.rs");
include!("tests/part_027.rs");

/// Mechanical audit behind
/// `run_closure_source_reads_locate_only_through_items`: every `.rs`
/// file is scanned (with `architecture/test-paths.txt` proving the
/// test files are covered, including ones with no tests name and no
/// `#[cfg(test)]` marker), and every `read`/`production`/
/// `read_ordered`/`read_chunks`/`production_chunks`/`read_with_root`
/// call naming the run root — by literal, const or alias — must live
/// in the two helper functions or the reasoned allowlist.
mod run_read_audit;
