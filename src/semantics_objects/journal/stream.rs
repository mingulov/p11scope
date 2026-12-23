//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

owned_state! {
    /// The consumed record stream: how far it was read, whether it is
    /// broken or over, and up to where history is void.
    pub(super) struct Stream {
        consumed_through: u64,
        stream_boundary: Option<crate::events::EventsConsumptionCut>,
        stream_broken: bool,
        /// Consumption upper bound of explicitly voided history
        /// (inclusive): births naming a cut below it refuse, so a key
        /// created after a void cannot certify the voided interval.
        /// Monotone; every fence-voiding seal advances it.
        voided_through: Tracked<u64>,
        invalidated: bool,
        stopped: bool,
    }
}

impl Stream {
    /// The highest ordinal consumed, in any form.
    pub(super) fn consumed_through(&self) -> u64 {
        self.consumed_through
    }

    /// Take the next consumption ordinal. A spent ordinal space
    /// invalidates the stream.
    pub(super) fn advance(&mut self) -> Option<u64> {
        let Some(next) = self.consumed_through.checked_add(1) else {
            self.invalidated = true;
            return None;
        };
        self.consumed_through = next;
        Some(next)
    }

    pub(super) fn is_broken(&self) -> bool {
        self.stream_broken
    }

    pub(super) fn break_stream(&mut self) {
        self.stream_broken = true;
    }

    pub(super) fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    pub(super) fn invalidate(&mut self) {
        self.invalidated = true;
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stopped
    }

    pub(super) fn stop(&mut self) {
        self.stopped = true;
    }

    /// History up to here (inclusive) is void.
    pub(super) fn voided_through(&self) -> u64 {
        *self.voided_through
    }

    /// The seal-scan input revision of the void fence.
    pub(super) fn voided_revision(&self) -> u64 {
        self.voided_through.revision()
    }

    /// Raise the void fence to `upper`; it never goes down.
    pub(super) fn void_through(&mut self, upper: u64) {
        let fenced = (*self.voided_through).max(upper);
        *self.voided_through.edit() = fenced;
    }

    /// The cut the stream has been read to.
    pub(super) fn boundary(&self) -> Option<&crate::events::EventsConsumptionCut> {
        self.stream_boundary.as_ref()
    }

    pub(super) fn read_to(&mut self, cut: Option<crate::events::EventsConsumptionCut>) {
        self.stream_boundary = cut;
    }

    /// Start again on a fresh stream at `cut`, after a break or disposal.
    pub(super) fn resync(&mut self, cut: &crate::events::EventsConsumptionCut) {
        self.stream_broken = false;
        self.invalidated = false;
        self.stream_boundary = Some(cut.clone());
    }

    pub(super) fn new() -> Self {
        Self {
            consumed_through: 0,
            stream_boundary: None,
            stream_broken: false,
            voided_through: Tracked::new(0),
            invalidated: false,
            stopped: false,
        }
    }
}
