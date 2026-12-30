//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! U0 presentation tests: ONE model for JSON and snapshots (A1/A2),
//! exact dashboard vocabulary with its distinctions (B2), and the
//! withheld semantic column (B3). JSON-vs-snapshot agreement is pinned
//! by parsing, not eyeballing.

use super::*;
use crate::report_reasons::SCAN_BUDGET_REASON;
include!("present_tests/part_001.rs");
include!("present_tests/part_002.rs");
include!("present_tests/part_003.rs");
include!("present_tests/part_004.rs");
include!("present_tests/part_005.rs");
include!("present_tests/part_006.rs");
include!("present_tests/part_007.rs");
include!("present_tests/part_008.rs");
include!("present_tests/part_009.rs");
include!("present_tests/part_010.rs");
include!("present_tests/part_011.rs");

#[path = "present_coverage_tests.rs"]
mod present_coverage_tests;
