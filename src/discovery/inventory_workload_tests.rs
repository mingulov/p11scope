//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Phase 4 breadth tests: scale, budgets, failure injection, churn,
//! shutdown, and honest history — every workload through the ONE harness
//! (`super`), every expectation an exact ledger over the real JSON path.

use super::*;
use crate::attach::Scope;
use crate::attach::capture::NativeDomainId;
use crate::capacity::{AttachCost, InventoryBudget};
include!("inventory_workload_tests/part_001.rs");
#[path = "inventory_workload_tests_oracle.rs"]
mod oracle;
include!("inventory_workload_tests/part_002.rs");
include!("inventory_workload_tests/part_003.rs");
include!("inventory_workload_tests/part_004.rs");
include!("inventory_workload_tests/part_005.rs");
include!("inventory_workload_tests/part_006.rs");
