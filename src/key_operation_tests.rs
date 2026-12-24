//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H9 key-operation acceptance tests: operation effects, the single S1
//! feed, positional key roles, metadata timing, bounded projection and
//! output-schema agreement. Reducer/feed/projection behavior is tested
//! through production authority only (real `EdgeSemantics` reducer, real
//! H8 seal ingress, real `Presentation`); reference model constructors
//! appear only where the brief's algorithm twins require them.

use crate::fixture_guard::DieWithParent as _;
include!("key_operation_tests/part_001.rs");
include!("key_operation_tests/part_002.rs");
include!("key_operation_tests/part_003.rs");
include!("key_operation_tests/part_004.rs");
include!("key_operation_tests/part_005.rs");
include!("key_operation_tests/part_006.rs");
include!("key_operation_tests/part_007.rs");
include!("key_operation_tests/part_008.rs");
include!("key_operation_tests/part_009.rs");
include!("key_operation_tests/part_010.rs");
include!("key_operation_tests/part_011.rs");
include!("key_operation_tests/part_012.rs");
include!("key_operation_tests/part_013.rs");
#[path = "key_operation_tests/vocabulary_maps.rs"]
mod vocabulary_maps;
use vocabulary_maps::assert_vocabulary_maps_are_exhaustive;
include!("key_operation_tests/part_014.rs");
include!("key_operation_tests/part_015.rs");
include!("key_operation_tests/part_016.rs");
include!("key_operation_tests/part_017.rs");
include!("key_operation_tests/part_018.rs");
include!("key_operation_tests/part_019.rs");
include!("key_operation_tests/part_020.rs");
include!("key_operation_tests/part_021.rs");
include!("key_operation_tests/part_022.rs");
include!("key_operation_tests/part_023.rs");
include!("key_operation_tests/part_024.rs");
include!("key_operation_tests/part_025.rs");
include!("key_operation_tests/part_026.rs");
include!("key_operation_tests/part_027.rs");
include!("key_operation_tests/part_028.rs");
include!("key_operation_tests/part_029.rs");
include!("key_operation_tests/part_030.rs");
include!("key_operation_tests/part_031.rs");
include!("key_operation_tests/part_032.rs");
include!("key_operation_tests/part_033.rs");
include!("key_operation_tests/part_034.rs");
include!("key_operation_tests/part_035.rs");
include!("key_operation_tests/part_036.rs");
include!("key_operation_tests/part_037.rs");
include!("key_operation_tests/part_038.rs");
include!("key_operation_tests/part_039.rs");
include!("key_operation_tests/part_040.rs");
include!("key_operation_tests/part_041.rs");
include!("key_operation_tests/part_042.rs");
include!("key_operation_tests/part_043.rs");
include!("key_operation_tests/part_044.rs");

// The settled-trailer seal test and the nested-verify relay test
// live in `key_operation_tests/length_relay.rs`.
mod length_relay;
include!("key_operation_tests/part_045.rs");
include!("key_operation_tests/part_046.rs");
include!("key_operation_tests/part_047.rs");
include!("key_operation_tests/part_048.rs");
include!("key_operation_tests/part_049.rs");
