//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_collector.rs
//!
//! Counter read windows, health and charged read reservations. Lives outside the parent ratchet row; included via `mod`.

use super::{CounterRow, CounterRows, ReadStage};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use std::mem::size_of;

/// Bounds encompass component reads, not an atomic kernel snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::metrics) struct ReadWindow {
    pub(in crate::metrics) started_ns: u64,
    pub(in crate::metrics) finished_ns: u64,
}

impl ReadWindow {
    pub(in crate::metrics) fn new(
        started_ns: Option<u64>,
        finished_ns: Option<u64>,
    ) -> Option<Self> {
        let (started_ns, finished_ns) = (started_ns?, finished_ns?);
        (started_ns <= finished_ns).then_some(Self {
            started_ns,
            finished_ns,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::metrics) struct CounterHealth {
    pub(in crate::metrics) saturated: bool,
    pub(in crate::metrics) contended: bool,
}

// The existing resources module pins Rust 1.101.0's x86-64 B-tree layout and
// allocator model. One full internal node per entry dominates retained tree
// requests; eight extra nodes cover the bounded split/root temporary chain.
// This is a conservative requested-allocation envelope, never an RSS bound.
pub(in crate::metrics) fn tree_bytes<K, V>(entries: usize) -> Option<usize> {
    let node = 16usize
        .checked_add(11usize.checked_mul(size_of::<K>().checked_add(size_of::<V>())?)?)?
        .checked_add(12 * 8)?
        .checked_add(OWNED_ALLOCATION_PADDING)?;
    entries.checked_add(8)?.checked_mul(node)
}

pub(in crate::metrics) fn vector_bytes<T>(capacity: usize) -> Option<usize> {
    capacity
        .checked_mul(size_of::<T>())?
        .checked_add(OWNED_ALLOCATION_PADDING)
}

/// Reserve before constructing the row Vec or any RV tree. The native reader
/// holds its separate transient reservation concurrently with this storage.
pub(in crate::metrics) struct ReadReservation {
    pub(in crate::metrics) rows: usize,
    pub(in crate::metrics) rv_keys: usize,
    pub(in crate::metrics) storage: ResourceLease,
}

impl ReadReservation {
    pub(in crate::metrics) fn reserve(
        rows: usize,
        rv_keys: usize,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, ReadStage> {
        let bytes = vector_bytes::<CounterRow>(rows)
            // Include one potentially empty root per row as well as keys.
            .and_then(|bytes| {
                bytes.checked_add(tree_bytes::<u64, u64>(rv_keys.checked_add(rows)?)?)
            })
            .and_then(|bytes| bytes.checked_add(size_of::<CounterRows>()))
            .and_then(|bytes| bytes.checked_add(2 * size_of::<usize>() + OWNED_ALLOCATION_PADDING))
            .ok_or(ReadStage::Budget)?;
        Ok(Self {
            rows,
            rv_keys,
            storage: reserve.reserve(bytes).map_err(|_| ReadStage::Budget)?,
        })
    }
}
