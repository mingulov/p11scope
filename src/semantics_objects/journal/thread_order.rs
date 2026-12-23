//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Per-thread ordering floors. They survive voids, exec and eras.
pub(super) struct ThreadOrder {
    /// Maintained open-population cardinalities for O(1) replay sizing:
    /// unconverted begins, ends awaiting conversion, and staged
    /// abandonments. Every open mutation below maintains them; replay
    /// sizing reads them without walking rows, so retries size without
    /// rereading the prefix. Debug builds recount and compare on every
    /// sample to catch drift.
    pub(super) floors: BTreeMap<u64, u64>,
    /// One ordered Session EVENTS/boot-clock namespace. Non-evicted
    /// physical-thread return fences complement native sequence floors:
    /// newly arriving STARTs must follow a proved physical API return.
    /// Existing retained overlapping STARTs are not compared to this.
    /// Both maps survive void, exec, era and native-thread-ticket changes.
    /// The pinned Rust B-tree requested-allocation estimate is 320 bytes
    /// per retained u64 pair plus 224 root/2560 split scratch: at the
    /// policy bound, 5,266,144 bytes. Count enforcement is active; full
    /// H9 shared-byte enforcement remains an explicit separate carry.
    pub(super) physical_return_floors: BTreeMap<u64, u64>,
}

impl ThreadOrder {
    pub(super) fn new() -> Self {
        Self {
            floors: BTreeMap::new(),
            physical_return_floors: BTreeMap::new(),
        }
    }
}
