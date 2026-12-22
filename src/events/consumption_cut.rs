//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/events.rs

use super::*;

pub(super) static NEXT_EVENTS_CURSOR: AtomicU64 = AtomicU64::new(0);

/// A snapshot of this retained consumer, never a timestamp or record count.
/// Cloning retains the same EVENTS allocation and original cursor lineage.
#[derive(Clone)]
pub(crate) struct EventsConsumptionCut {
    pub(super) events: EventsDomain,
    pub(super) cursor: u64,
    pub(super) consumer: usize,
    pub(super) producer: usize,
    pub(super) malformed: u64,
    pub(super) discarded: u64,
}

impl std::fmt::Debug for EventsConsumptionCut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventsConsumptionCut(<private>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EventsCutRefusal {
    Untracked,
    Exhausted,
    Positions,
}

impl EventsConsumptionCut {
    pub(crate) fn producer_bound(&self) -> usize {
        self.producer
    }

    pub(crate) fn consumed(&self) -> usize {
        self.consumer
    }

    /// Only byte/cursor containment. Earlier originals may end before Q,
    /// and malformed/discarded history remains the audit's responsibility.
    pub(crate) fn within_producer_bound(&self, bound: &Self) -> bool {
        self.same_cursor(bound)
            && self.consumer <= bound.producer
            && self.producer <= bound.producer
    }

    pub(crate) fn at_producer_bound(&self, bound: &Self) -> bool {
        self.within_producer_bound(bound) && self.consumer == bound.producer
    }

    pub(crate) fn same_boundary(&self, other: &Self) -> bool {
        self.same_cursor(other)
            && self.consumer == other.consumer
            && self.malformed == other.malformed
            && self.discarded == other.discarded
    }
    pub(super) fn same_cursor(&self, other: &Self) -> bool {
        self.events.same_allocation(&other.events) && self.cursor == other.cursor
    }
    pub(crate) fn clean_successor_of(&self, before: &Self) -> bool {
        self.same_cursor(before)
            && self.consumer >= before.consumer
            && self.malformed == before.malformed
            && self.discarded == before.discarded
    }
    pub(crate) fn is_initial(&self) -> bool {
        self.consumer == 0 && self.malformed == 0 && self.discarded == 0
    }
    pub(crate) fn is_drained(&self) -> bool {
        self.consumer == self.producer
    }
    pub(crate) fn events(&self) -> &EventsDomain {
        &self.events
    }
    pub(crate) fn cursor(&self) -> u64 {
        self.cursor
    }
}
