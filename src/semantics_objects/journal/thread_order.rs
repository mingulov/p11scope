//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

owned_state! {
    /// Per-thread ordering floors. They survive voids, exec and eras.
    pub(super) struct ThreadOrder {
        /// Maintained open-population cardinalities for O(1) replay sizing:
        /// unconverted begins, ends awaiting conversion, and staged
        /// abandonments. Every open mutation below maintains them; replay
        /// sizing reads them without walking rows, so retries size without
        /// rereading the prefix. Debug builds recount and compare on every
        /// sample to catch drift.
        floors: BTreeMap<u64, u64>,
        /// One ordered Session EVENTS/boot-clock namespace. Non-evicted
        /// physical-thread return fences complement native sequence floors:
        /// newly arriving STARTs must follow a proved physical API return.
        /// Existing retained overlapping STARTs are not compared to this.
        /// Both maps survive void, exec, era and native-thread-ticket changes.
        /// The pinned Rust B-tree requested-allocation estimate is 320 bytes
        /// per retained u64 pair plus 224 root/2560 split scratch: at the
        /// policy bound, 5,266,144 bytes. Count enforcement is active; full
        /// H9 shared-byte enforcement remains an explicit separate carry.
        physical_return_floors: BTreeMap<u64, u64>,
    }
}

impl ThreadOrder {
    /// The highest native sequence observed for one thread.
    pub(super) fn sequence_floor(&self, thread: u64) -> Option<u64> {
        self.floors.get(&thread).copied()
    }

    /// Whether a new thread no longer fits the sequence floors.
    pub(super) fn sequences_full(&self, thread: u64, limit: usize) -> bool {
        !self.floors.contains_key(&thread) && self.floors.len() >= limit
    }

    pub(super) fn record_sequence(&mut self, thread: u64, sequence: u64) {
        self.floors.insert(thread, sequence);
    }

    /// Whether a new thread no longer fits the return fences.
    pub(super) fn returns_full(&self, pid_tgid: u64, limit: usize) -> bool {
        !self.physical_return_floors.contains_key(&pid_tgid)
            && self.physical_return_floors.len() >= limit
    }

    /// Reserve a thread's return fence and read it.
    pub(super) fn reserve_return(&mut self, pid_tgid: u64) -> u64 {
        *self.physical_return_floors.entry(pid_tgid).or_default()
    }

    pub(super) fn return_floor(&self, pid_tgid: u64) -> Option<u64> {
        self.physical_return_floors.get(&pid_tgid).copied()
    }

    /// Advance one physical namespace's return fence past a consumed
    /// proved return. The single consumption point for normal claim
    /// consumption and exact orphan release alike: a proved return
    /// that leaves the store must fence stale begins on its thread,
    /// across exec and native-ticket resets. False (fail closed, no
    /// write) when the namespace was never reserved: only callers
    /// holding proved returns call this.
    pub(super) fn advance_return(&mut self, pid_tgid: u64, return_ns: u64) -> bool {
        let Some(floor) = self.physical_return_floors.get_mut(&pid_tgid) else {
            return false;
        };
        *floor = (*floor).max(return_ns);
        true
    }

    pub(super) fn new() -> Self {
        Self {
            floors: BTreeMap::new(),
            physical_return_floors: BTreeMap::new(),
        }
    }
}
