//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capture facade contracts. Only kernel link/map IO is replaced: the
//! attach set, its retained pins, and the entry validators are production.

use super::super::activation::InventoryAttachRequest;
use super::super::callers::{BatchToken, BatchUnsupported, CallerBatchStep, CallerUseIo};
use super::*;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionPolicy;
use crate::process::TaskStat;
use p11scope_ebpf_common::inventory_callers::CALLER_ENTRY_COUNT_SATURATED;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
include!("tests/part_001.rs");
include!("tests/part_002.rs");

#[path = "health_tests.rs"]
mod health_tests;
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/part_009.rs");
include!("tests/part_010.rs");
