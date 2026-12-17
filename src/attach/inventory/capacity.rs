//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory.rs
//!
//! Inventory endpoint-capacity computation. Lives outside the
//! parent ratchet row; included via `mod`.

use super::{InventoryBudget, NonZeroU32, Result, bail};
use anyhow::Context as _;

pub(super) fn inventory_capacity(budget: InventoryBudget) -> Result<NonZeroU32> {
    let n =
        u32::try_from(budget.endpoint_limit()).context("Inventory budget exceeds u32 capacity")?;
    let n = NonZeroU32::new(n).context("Inventory budget capacity must be non-zero")?;
    if budget.payload_bytes() != u64::from(n.get()) * 8 {
        bail!("Inventory payload budget disagrees with its endpoint capacity");
    }
    Ok(n)
}
