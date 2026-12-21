//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! U1 dashboard tests: deterministic rendering + REAL PTY coverage
//! (scrolling, resize, small terminals, Unicode/control, exit/
//! restoration, large inventories), JSON-vs-dashboard replay
//! agreement, and the dashboard-on/off risk gate.

use super::*;
use crate::attach::selected_detailed::baseline::PromotionBaselineBatch;
include!("dashboard_tests/part_001.rs");
include!("dashboard_tests/part_002.rs");
include!("dashboard_tests/part_003.rs");
include!("dashboard_tests/part_004.rs");
include!("dashboard_tests/part_005.rs");
include!("dashboard_tests/part_006.rs");
include!("dashboard_tests/part_007.rs");

#[path = "dashboard_coverage_tests.rs"]
mod dashboard_coverage_tests;
