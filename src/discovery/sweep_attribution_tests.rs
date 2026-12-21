//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C1b pure-core tests: more processes than the deep-scan cap, many
//! identical callers, and every confirmation and identity hazard.

use super::*;
use crate::discovery::engine::select_deep_scan_candidates;
use crate::discovery::proof_stats::{MAX_PROOF_STAT_THREADS, MIN_PARALLEL_BATCH};
use crate::fixture_guard::{DieWithParent as _, RetainCoverageProfile as _};
use p11scope_manifest::maps::Device;
use std::cell::RefCell;
use std::collections::HashMap;
include!("sweep_attribution_tests/part_001.rs");
include!("sweep_attribution_tests/part_002.rs");
include!("sweep_attribution_tests/part_003.rs");
include!("sweep_attribution_tests/part_004.rs");
include!("sweep_attribution_tests/part_005.rs");
include!("sweep_attribution_tests/part_006.rs");
include!("sweep_attribution_tests/part_007.rs");
include!("sweep_attribution_tests/part_008.rs");
include!("sweep_attribution_tests/part_009.rs");
include!("sweep_attribution_tests/part_010.rs");
include!("sweep_attribution_tests/part_011.rs");
include!("sweep_attribution_tests/part_012.rs");

#[path = "d4_ext4_cells.rs"]
mod d4_ext4_cells;
#[path = "d4_overlay_cells.rs"]
mod d4_overlay_cells;
#[path = "d4_population_cells.rs"]
mod d4_population_cells;
#[path = "d4_zombie_cells.rs"]
mod d4_zombie_cells;
