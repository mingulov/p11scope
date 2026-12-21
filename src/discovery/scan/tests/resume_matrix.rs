//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Resume-model acceptance matrix (E4 shared kernel x fault conditions).
//!
//! Included from `scan.rs` tests (`mod resume_matrix`): every inventory
//! scope funnels through this per-object kernel, so a defect here affects
//! every scope. Each cell runs a ROOMY single-pass reference and a SPLIT
//! multi-pass run under the fault, then requires full equivalence of the
//! converged result (tables, interfaces, linkage, finished-scan) plus the
//! condition's discard/revalidate behavior. Cells return `Err` details on
//! mismatch (no early panic), so one run reports the whole table.

use super::*;
include!("resume_matrix/part_001.rs");
include!("resume_matrix/part_002.rs");
