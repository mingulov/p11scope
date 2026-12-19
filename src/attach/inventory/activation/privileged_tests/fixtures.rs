//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/activation/privileged_tests.rs
//!
//! Fixture budget/window constructors. Lives outside the parent
//! ratchet row; included via `mod`.

use super::{CallerBudget, Duration, Instant, InventoryBudget, InventoryReadWindow};

pub(super) fn budget() -> InventoryBudget {
    InventoryBudget::new(576, 4608).unwrap()
}
pub(super) fn caller_budget(pairs: u64) -> CallerBudget {
    CallerBudget::new(budget(), pairs, 4608 + 64 * pairs).unwrap()
}
pub(super) fn window() -> InventoryReadWindow {
    InventoryReadWindow::new(576, Instant::now() + Duration::from_secs(3)).unwrap()
}
