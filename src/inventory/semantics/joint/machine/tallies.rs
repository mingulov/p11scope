//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The machine's diagnostic counts. Nothing decides from them.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct Tallies {
        /// Diagnostic close-reason counts for pre-grant linked quanta
        /// (F4). Read by tests and the debug taint line.
        #[cfg_attr(not(any(test, debug_assertions)), allow(dead_code))]
        pregrant_close_counts: PregrantCloseCounts,
        /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
        /// collected batches refused at the accumulator merge. Saturating;
        /// instrumentation only, never authority.
        birth_merge_refused: u64,
    }
}

impl Tallies {
    /// Count one pre-grant linked close under its reason. Callers
    /// gate on pre-grant + linked; the only production effect is the
    /// increment.
    pub(super) fn note_pregrant_close(&mut self, reason: PregrantCloseReason) {
        let counts = &mut self.pregrant_close_counts;
        match reason {
            PregrantCloseReason::Timeout => counts.timeout = counts.timeout.saturating_add(1),
            PregrantCloseReason::RawCapacity => {
                counts.raw_capacity = counts.raw_capacity.saturating_add(1);
            }
            PregrantCloseReason::MaxPending => {
                counts.max_pending = counts.max_pending.saturating_add(1);
            }
            PregrantCloseReason::Q => counts.q = counts.q.saturating_add(1),
            PregrantCloseReason::Request => counts.request = counts.request.saturating_add(1),
            PregrantCloseReason::Custody => counts.custody = counts.custody.saturating_add(1),
            PregrantCloseReason::BeginTable => {
                counts.begin_table = counts.begin_table.saturating_add(1);
            }
            PregrantCloseReason::NoHold => counts.no_hold = counts.no_hold.saturating_add(1),
        }
    }

    #[cfg(any(test, debug_assertions))]
    pub(super) fn pregrant_close_counts(&self) -> PregrantCloseCounts {
        self.pregrant_close_counts
    }

    /// Count one merge-refused batch's birth-bearing receipts into
    /// the funnel. The refused batch is never retried, so this counts
    /// exactly once.
    pub(super) fn note_merge_refused_births(&mut self, original: &Collected) {
        let births = original
            .reports
            .as_ref()
            .and_then(|reports| reports.refused.as_ref())
            .map_or(0, |refused| {
                crate::semantic_capture::count_birth_receipts(refused.current_receipts())
            });
        self.birth_merge_refused = self.birth_merge_refused.saturating_add(births);
    }

    pub(super) fn birth_merge_refused(&self) -> u64 {
        self.birth_merge_refused
    }
}
