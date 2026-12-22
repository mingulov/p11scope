//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D4 overlay cells: xino on/off/same-fs backend parity and divergence.
//!
//! Lane A (pre-6.8) renders the backing inode in maps; lane B (6.8+)
//! the overlay inode, while map_files follows the overlay path on both
//! (D-C7 finding 1). The corrected lane table binds every row: lower
//! parity, post-copy-up parity (A) or D-C7-3 (B), two-mount D-C7-2 (A)
//! or parity-none (B), the xino-off collision (parity-none on A, named
//! mismatch on B), and wrong-file/data-only negatives. Same-fs rows
//! qualify the usual container layout against xino-on behavior.
//!
//! If the recorded truth ever shows map_files rendering the backing
//! file on ext4 layers instead, the N4 identity-key branch takes over:
//! the key is its own identity, the kernel leg classifies "no kernel
//! proof (identity key)", and no lane-A row flips as kernel parity. A
//! row that takes the branch prints a distinct verdict and trips the
//! cell: the top level then fails named instead of printing its table
//! verdict, so a ready pair can never qualify silently.
//! The stat-based xino verdict (never mountinfo) gates the requested
//! mode; a contradiction fails the cell.

use super::*;
use scopekit_procfs::mountinfo::lower_candidates_from_mountinfo;
use std::time::{Duration, Instant};
include!("d4_overlay_cells/part_001.rs");
include!("d4_overlay_cells/part_002.rs");
include!("d4_overlay_cells/part_003.rs");
include!("d4_overlay_cells/part_004.rs");
include!("d4_overlay_cells/part_005.rs");
include!("d4_overlay_cells/part_006.rs");
include!("d4_overlay_cells/part_007.rs");
include!("d4_overlay_cells/part_008.rs");
