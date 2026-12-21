//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::scan_pass::BUDGET_STOP_DEMOTE_AFTER;
include!("scan_freshness_tests/part_001.rs");
include!("scan_freshness_tests/part_002.rs");
