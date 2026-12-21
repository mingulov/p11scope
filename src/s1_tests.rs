//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! S1 validation: reference-model sequences (D1), the false-join
//! matrix (D2), Phase-4 workload replay with four-way agreement (D3),
//! and the matched overhead runs (D5) — all through the real reducer
//! and the SAME in-crate harness, asserting rendered JSON.
//!
//! Every sequence drives scripted [`SemanticCall`] streams through the
//! production batch boundary (stage → `commit_batch` → render) and
//! asserts calls ≠ operations counts plus the exact end state. D4
//! (public-command matrix) lives in `tests/inventory_command.rs`.

use crate::discovery::caller_registry::{CallerId, ModuleInfo, ModuleKey, RegistryLimits};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_dashboard::{DashboardState, DetailPage, Viewport, render_frame};
use crate::inventory_events::{EventWriter, emit_snapshot_as_events};
use crate::inventory_present::{Presentation, render_snapshot_with_verbosity};
use crate::semantics_edge::SemanticCall;
use p11scope_ebpf_common::{SESSION_NONE, capture};
use pkcs11_types::CkRv;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[path = "s1_tests/resource_probe.rs"]
mod resource_probe;
include!("s1_tests/part_001.rs");
include!("s1_tests/part_002.rs");
include!("s1_tests/part_003.rs");
include!("s1_tests/part_004.rs");
include!("s1_tests/part_005.rs");
include!("s1_tests/part_006.rs");
include!("s1_tests/part_007.rs");
