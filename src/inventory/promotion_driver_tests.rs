//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

//! DR37 driver wiring: takes refuse honestly behind the resolver
//! seam, service statuses apply to the mailbox with gap records,
//! operator cancel winds work down to a confirmed end, retiring
//! domains poll the completion minter, and the stop path drains
//! bounded without installing.
use super::*;
include!("promotion_driver_tests/part_001.rs");
include!("promotion_driver_tests/part_002.rs");
include!("promotion_driver_tests/part_003.rs");
include!("promotion_driver_tests/part_004.rs");
include!("promotion_driver_tests/part_005.rs");
include!("promotion_driver_tests/part_006.rs");
include!("promotion_driver_tests/part_007.rs");
include!("promotion_driver_tests/part_008.rs");
include!("promotion_driver_tests/part_009.rs");
include!("promotion_driver_tests/part_010.rs");
include!("promotion_driver_tests/part_011.rs");
include!("promotion_driver_tests/part_012.rs");
include!("promotion_driver_tests/part_013.rs");

// `#[path]` cannot escape an inline module's virtual directory,
// so the Driver home file joins through `include!` under the
// contract's `joint_cells` module (§8.7).
mod joint_cells;
