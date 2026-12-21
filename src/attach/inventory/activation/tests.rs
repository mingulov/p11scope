//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Behavioral contracts for the production Inventory activation helpers.
//! Only kernel link/map operations are replaced; target pinning uses real files.

#[cfg(not(feature = "stub-object-attributes"))]
use super::info_scrub_step::scrub_table_capacity_with;
use super::*;

#[path = "evidence_tests.rs"]
mod evidence;
#[path = "exit_retention_tests.rs"]
mod exit_retention;
include!("tests/part_001.rs");

#[path = "retirement_concurrency_tests.rs"]
mod bounded_concurrency;
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
