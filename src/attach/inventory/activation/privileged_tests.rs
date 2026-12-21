//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned, ignored live gates. The parent runs these serially with its BPF lane.
use super::owned_ids::OwnedIds;
use super::*;
include!("privileged_tests/part_001.rs");
mod fixtures;
include!("privileged_tests/part_002.rs");
include!("privileged_tests/part_003.rs");
include!("privileged_tests/part_004.rs");
include!("privileged_tests/part_005.rs");
include!("privileged_tests/part_006.rs");
include!("privileged_tests/part_007.rs");
include!("privileged_tests/part_008.rs");
include!("privileged_tests/part_009.rs");
include!("privileged_tests/part_010.rs");
include!("privileged_tests/part_011.rs");
include!("privileged_tests/part_012.rs");
include!("privileged_tests/part_013.rs");
include!("privileged_tests/part_014.rs");
include!("privileged_tests/part_015.rs");
include!("privileged_tests/part_016.rs");
include!("privileged_tests/part_017.rs");
