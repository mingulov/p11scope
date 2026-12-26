//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned, ignored end-to-end gate for the v0.5.0 headline command:
//! `inventory --system --manifest` over a live SoftHSM2 ledger workload
//! through the real CLI surface (`cli::parse` + `inventory::run`).
//! Root BPF lane, run serially through `scripts/run-privileged-lib-tests.sh`.
//! The workload dlopens after a gate the cell opens once the native
//! attach has settled, so its calls are post-attach (R-34b). The cell
//! asserts rc 0 plus populated S1 edges (mechanisms and API results)
//! or named route-loss gaps (R-51); a run with neither fails as a
//! silent drop. It also asserts the `journal_unavailable` S1 marker.
//! Prints MAN1_E2E lines.
//!
//! The scale cell below reuses the same live `inventory --system
//! --manifest` shape over 4,097+ admitted endpoints: distinct SoftHSM2
//! copies (one manifest each, full exported surface) held mapped by a
//! single holder process, plus the gated ledger caller that must grow
//! a populated S1 edge. Prints SCALE2_E2E lines.

use super::*;
use crate::fixture_guard::{DieWithParent as _, RetainCoverageProfile as _};
use anyhow::ensure;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
include!("manifest_e2e_tests/part_001.rs");
include!("manifest_e2e_tests/part_002.rs");
include!("manifest_e2e_tests/part_003.rs");
include!("manifest_e2e_tests/part_004.rs");
include!("manifest_e2e_tests/part_005.rs");
include!("manifest_e2e_tests/part_006.rs");

#[path = "manifest_e2e_tests/churn_cell.rs"]
mod churn_cell;
include!("manifest_e2e_tests/part_007.rs");
include!("manifest_e2e_tests/part_008.rs");
include!("manifest_e2e_tests/part_009.rs");
include!("manifest_e2e_tests/part_010.rs");
include!("manifest_e2e_tests/part_011.rs");
include!("manifest_e2e_tests/part_012.rs");
