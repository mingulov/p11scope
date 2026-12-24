//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whose the last calls of a process are that ended near the end of a capture.

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The kernel counts for one process and one program of it: the key of a
    /// count holds the process's ticket and its exec number. So calls of a
    /// pair that already counts for a caller are that caller's, also when it
    /// ended meanwhile.
    ///
    /// True only after the stop and for a process that is gone or replaced:
    /// before the stop a pass records the end, and a caller that still runs
    /// needs no such rule. A process that ran another program just before the
    /// stop still runs, so this is false for it: if no look had confirmed its
    /// row, its last calls stay out, with a gap.
    pub(super) fn last_calls_are_its_own(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        if !self.stop.is_stopped()
            || recovery.blocked
            || Self::retirement_armed(recovery)
            || !matches!(
                self.pairs.pair_targets.get(&key),
                Some(PairTarget::Bound { .. })
            )
        {
            return false;
        }
        self.adapter.record(recovery.caller).is_some_and(|record| {
            !record.retired
                && self.adapter.live_id(record.pid) == Some(recovery.caller)
                && self
                    .adapter
                    .live_pin(record.pid)
                    .is_some_and(|(_, pin)| !self.adapter.source().still_the_same(pin))
        })
    }
}
