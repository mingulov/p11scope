//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[allow(dead_code)]
mod support;
include!("artifact_contracts/part_001.rs");

#[path = "support/transport_boundaries.rs"]
mod transport_boundaries;

mod artifact_contract_exec_stub;
#[path = "support/join_parts.rs"]
mod join_parts;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("artifact_contracts/part_002.rs");
include!("artifact_contracts/part_003.rs");
include!("artifact_contracts/part_004.rs");
include!("artifact_contracts/part_005.rs");
include!("artifact_contracts/part_006.rs");
include!("artifact_contracts/part_007.rs");
include!("artifact_contracts/part_008.rs");
include!("artifact_contracts/part_009.rs");
include!("artifact_contracts/part_010.rs");
include!("artifact_contracts/part_011.rs");
include!("artifact_contracts/part_012.rs");
include!("artifact_contracts/part_013.rs");
include!("artifact_contracts/part_014.rs");
include!("artifact_contracts/part_015.rs");
include!("artifact_contracts/part_016.rs");
include!("artifact_contracts/part_017.rs");
include!("artifact_contracts/part_018.rs");
#[path = "artifact_contracts/help.rs"]
mod help;
include!("artifact_contracts/part_019.rs");
include!("artifact_contracts/part_020.rs");
include!("artifact_contracts/part_021.rs");
include!("artifact_contracts/part_022.rs");
include!("artifact_contracts/part_023.rs");
include!("artifact_contracts/part_024.rs");
include!("artifact_contracts/part_025.rs");
include!("artifact_contracts/part_026.rs");
include!("artifact_contracts/part_027.rs");
include!("artifact_contracts/part_028.rs");
include!("artifact_contracts/part_029.rs");
include!("artifact_contracts/part_030.rs");
include!("artifact_contracts/part_031.rs");
include!("artifact_contracts/part_032.rs");
include!("artifact_contracts/part_033.rs");
include!("artifact_contracts/part_034.rs");
include!("artifact_contracts/part_035.rs");
include!("artifact_contracts/part_036.rs");
include!("artifact_contracts/part_037.rs");
