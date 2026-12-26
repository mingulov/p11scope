//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/metrics/counter_collector.rs
//!
//! Counter read windows, health and charged read reservations. Lives outside the parent ratchet row; included via `mod`.

use super::{CounterRow, CounterRows, ReadStage};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceReserver,
};
use scopekit_credit::memory_size;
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

// The charge of one tree, plus eight nodes for the temporary chain while nodes
// split. This is a bound of the requested allocations, never of the RSS.
pub(in crate::metrics) fn tree_bytes<K, V>(entries: usize) -> Option<usize> {
    memory_size::<K, V>(entries)?.checked_add(memory_size::<K, V>(1)?.checked_mul(8)?)
}

/// `trees` separate trees with `entries` entries between them: each of them
/// may need a node of its own.
pub(in crate::metrics) fn trees_bytes<K, V>(trees: usize, entries: usize) -> Option<usize> {
    memory_size::<K, V>(1)?
        .checked_mul(trees)?
        .checked_add(tree_bytes::<K, V>(entries)?)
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
            .and_then(|bytes| bytes.checked_add(trees_bytes::<u64, u64>(rows, rv_keys)?))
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
