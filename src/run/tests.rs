//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::capture_common::{decide_discovery_pass, run_discovery_pass};
use super::*;
use crate::attach::BackendSelection;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::fixture_guard::DieWithParent as _;
use crate::report_reasons::{RUN_TREE_DEGRADED, TABLE_UNAVAILABLE};
use std::ffi::OsString;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};
mod loop_wiring;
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
include!("tests/part_028.rs");
