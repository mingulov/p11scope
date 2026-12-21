//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_count_eligibility.rs
//!
//! Count ownership: causes, memory rows and test censuses.

use super::*;

impl CountOwnership {
    pub(in crate::discovery::engine::inventory_coordinator) fn revocation_cause(
        &self,
        caller: CallerId,
        object: u32,
    ) -> RevocationCause {
        self.summaries
            .get(&(caller, object))
            .map_or(RevocationCause::None, |summary| summary.revocation_cause)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn last_cause(
        &self,
        caller: CallerId,
        object: u32,
    ) -> RevocationCause {
        self.summaries
            .get(&(caller, object))
            .map_or(RevocationCause::None, |summary| summary.last_cause)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn ordinary_sequence(
        &self,
        caller: CallerId,
        object: u32,
    ) -> u64 {
        self.summaries
            .get(&(caller, object))
            .map_or(0, |summary| summary.ordinary_sequence)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn index_failure(&self) -> u64 {
        self.index
            .as_ref()
            .map_or(0, |index| index.last_authority_failure)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn caller_authority_failure(
        &self,
        caller: CallerId,
    ) -> u64 {
        self.callers
            .get(&caller)
            .map_or(0, |slot| slot.last_authority_failure)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn newest_accepted_post(
        &self,
        caller: CallerId,
    ) -> u64 {
        self.callers
            .get(&caller)
            .map_or(0, |slot| slot.newest_accepted_post)
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn state_layouts()
    -> (usize, usize, usize) {
        (
            std::mem::size_of::<CandidateSummary>(),
            std::mem::size_of::<CallerObservation>(),
            std::mem::size_of::<MembershipIndex>(),
        )
    }

    /// One `-v` memory row for the retained ownership structures:
    /// headers, charged associations, summaries and index cells.
    /// Pending cleanup stays charged in `associations` until the
    /// bounded drain releases it, so it rides there, never as a
    /// second row. The index arm counts the same census as
    /// `retained_cells`: live and stale cells plus each build
    /// cursor's retained keys. Read only on the memory-emit path.
    pub(in crate::discovery::engine::inventory_coordinator) fn memory_row(
        &self,
    ) -> crate::memory_counters::CounterRow {
        use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
        use std::mem::size_of;
        let cells = |index: &MembershipIndex| {
            index.cells
                + index
                    .cursor
                    .as_ref()
                    .map_or(0, CountMembershipCursor::retained_keys)
        };
        let rows = [
            counter_row(self.callers.len(), size_of::<CallerId>(), HEAP_MAP_ENTRY),
            counter_row(self.associations, size_of::<ModuleKey>(), HEAP_MAP_ENTRY),
            counter_row(
                self.summaries.len(),
                size_of::<(CallerId, u32)>() + size_of::<CandidateSummary>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.index.as_ref().map_or(0, cells) + self.stale_index.as_ref().map_or(0, cells),
                size_of::<ModuleKey>(),
                HEAP_MAP_ENTRY,
            ),
        ];
        crate::memory_counters::CounterRow {
            len: rows.iter().map(|row| row.len).sum(),
            bytes: rows.iter().map(|row| row.bytes).sum(),
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn caller_headers(&self) -> usize {
        self.callers.len()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn cleanup_cells(&self) -> usize {
        self.cleanup.iter().map(|entry| entry.cells).sum()
    }

    /// Live/stale index census for the memory-row twin:
    /// (index cells, index cursor keys, stale cells, stale cursor
    /// keys). Cursor keys use the same per-key count as the emit
    /// path.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn index_census(
        &self,
    ) -> (usize, usize, usize, usize) {
        let census = |index: &MembershipIndex| {
            (
                index.cells,
                index
                    .cursor
                    .as_ref()
                    .map_or(0, CountMembershipCursor::retained_keys),
            )
        };
        let (cells, cursor) = self.index.as_ref().map_or((0, 0), census);
        let (stale_cells, stale_cursor) = self.stale_index.as_ref().map_or((0, 0), census);
        (cells, cursor, stale_cells, stale_cursor)
    }

    /// Live/stale cursor option presence for the memory-row twin:
    /// `((after, modules_after), (stale after, stale modules_after))`.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn index_cursor_options(
        &self,
    ) -> ((bool, bool), (bool, bool)) {
        let options = |index: &MembershipIndex| {
            index
                .cursor
                .as_ref()
                .map_or((false, false), CountMembershipCursor::option_presence)
        };
        (
            self.index.as_ref().map_or((false, false), options),
            self.stale_index.as_ref().map_or((false, false), options),
        )
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn summary_rows(&self) -> usize {
        self.summaries.len()
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn retained_cells(
        &self,
    ) -> (usize, usize, usize) {
        let cells = |index: &MembershipIndex| {
            index.cells
                + index
                    .cursor
                    .as_ref()
                    .map_or(0, CountMembershipCursor::retained_keys)
        };
        (
            self.associations,
            self.index.as_ref().map_or(0, cells) + self.stale_index.as_ref().map_or(0, cells),
            self.summaries.len(),
        )
    }

    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn exhaust_epochs(&mut self) {
        for slot in self.callers.values_mut() {
            slot.epoch = Some(u64::MAX);
        }
        for summary in self.summaries.values_mut() {
            summary.epoch = Some(u64::MAX);
            summary.ordinary_sequence = u64::MAX;
        }
        self.pass = Some(u64::MAX);
    }
}
