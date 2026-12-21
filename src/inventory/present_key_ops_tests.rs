//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Family-28 key-operation text summary: the `key operations:` block
//! `render_snapshot` prints directly after the `coverage:` line — one
//! header line plus one indented line per provider and category. Counts
//! per operation category from the shared `ObjectObservations` — the
//! same tallies the dashboard line shows, never object identity.

use super::*;
use crate::discovery::caller_registry::ModuleId;
use crate::discovery::caller_registry::RegistryLimits;
use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, RegistryInstanceId};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::inventory_dashboard::{DashboardState, DisplayFrame, LogTail, Viewport, render_frame};
include!("present_key_ops_tests/part_001.rs");
include!("present_key_ops_tests/part_002.rs");
include!("present_key_ops_tests/part_003.rs");
include!("present_key_ops_tests/part_004.rs");
include!("present_key_ops_tests/part_005.rs");
include!("present_key_ops_tests/part_006.rs");

#[path = "present_key_ops_gaps_tests.rs"]
mod present_key_ops_gaps_tests;
