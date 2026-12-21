//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Focused CBOM twins: classifier mapping, mechanism union, key
//! filtering, profile input and degraded-row handling.

use serde_json::{Value, json};

use super::classify::classify;
use super::input::{parse_input, parse_input_with_limits};
use crate::inventory_diff::input::rustsec_2026_0650_probe;
include!("cbom_tests/part_001.rs");
include!("cbom_tests/part_002.rs");
include!("cbom_tests/part_003.rs");
include!("cbom_tests/part_004.rs");
include!("cbom_tests/part_005.rs");
