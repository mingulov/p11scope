//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! How much memory is charged for what the observer keeps.

use std::mem::{align_of, size_of};

/// Allocator bookkeeping charged on top of each owned allocation, separate
/// from RSS.
pub const ALLOCATION_PADDING: usize = 32;

/// An upper bound of the heap one `std` B-tree of `entries` entries asks
/// for. `None` for keys or values aligned over 8 bytes and on overflow.
///
/// Rust 1.101.0 `alloc::collections::btree::node` has B=6: eleven keys and
/// values, a 16-byte header and, in an internal node, twelve edges (64-bit).
/// Every node but the root keeps at least five entries, so `entries` need at
/// most `1 + (entries - 1) / 5` nodes, and an empty tree has none. Each is
/// charged as an internal node.
pub fn memory_size<K, V>(entries: usize) -> Option<usize> {
    if align_of::<K>() > 8 || align_of::<V>() > 8 {
        return None;
    }
    if entries == 0 {
        return Some(0);
    }
    let node = size_of::<K>()
        .checked_add(size_of::<V>())?
        .checked_mul(11)?
        .checked_add(16 + 12 * 8)?
        .checked_next_multiple_of(8)?
        .checked_add(ALLOCATION_PADDING)?;
    (1 + (entries - 1) / 5).checked_mul(node)
}
