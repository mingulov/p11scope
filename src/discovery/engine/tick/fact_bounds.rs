//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/tick.rs
//! Byte reservations for the tick’s selection-fact entries.

use super::{
    FACTS_TREE_ENTRY_OVERHEAD, SelectionClaim, SelectionClaimKey, SelectionTableFact,
    SelectionTableKey,
};

/// Fixed allowance for one timing key's heap strings. The key's sha
/// field is private to identity.rs; a hex sha is 64 bytes, so 256 is a
/// generous bound, documented here instead of measured.
pub(super) const FACTS_TIMING_KEY_STRINGS: usize = 256;

/// Byte bound for one claim entry with a measured path.
pub(super) fn facts_claim_entry_bound(path_len: usize) -> Option<usize> {
    std::mem::size_of::<SelectionClaimKey>()
        .checked_add(std::mem::size_of::<SelectionClaim>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(path_len)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}

/// Byte bound for one table entry with measured target strings.
pub(super) fn facts_table_entry_bound(targets_bytes: usize) -> Option<usize> {
    std::mem::size_of::<SelectionTableKey>()
        .checked_add(std::mem::size_of::<SelectionTableFact>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(targets_bytes)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}
